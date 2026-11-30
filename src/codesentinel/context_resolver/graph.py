from collections import defaultdict, deque
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from itertools import chain

from tree_sitter import Node

from codesentinel.context_resolver.java import (
    CLASS_REFERENCES,
    Declaration,
    JavaFile,
    children,
    line,
    text,
    type_name,
)
from codesentinel.context_resolver.models import Relationship

_CALLS = {"method_invocation", "object_creation_expression"}
_BASES = {"superclass", "super_interfaces", "extends_interfaces"}
_COMMON_TYPES = {
    "",
    "var",
    "void",
    "boolean",
    "byte",
    "short",
    "int",
    "long",
    "char",
    "float",
    "double",
    "Object",
    "String",
    "Override",
    "List",
    "Set",
    "Map",
    "Optional",
    "Logger",
}


def _bases(item: Declaration) -> Iterator[tuple[str, Node]]:
    for clause in children(item.node):
        if clause.type in _BASES:
            for entry in children(clause):
                for base in children(entry) if entry.type == "type_list" else [entry]:
                    yield clause.type, base


def _named_class_reference(node: Node) -> str:
    if node.type in {"annotation", "marker_annotation"}:
        return text(node.child_by_field_name("name"))
    if node.parent and node.parent.type == "scoped_type_identifier":
        return ""
    return type_name(node)


def _receiver_type(item: Declaration, receiver: Node, at: Node) -> str | None:
    owner = item.enclosing_type
    if receiver.type == "identifier":
        name = text(receiver)
        binding = item.file.binding_type(item, name, at)
        if binding is not None:
            return binding
        return item.file.field_types(owner).get(name) if owner else None
    if receiver.type == "field_access" and owner:
        if text(receiver.child_by_field_name("object")) == "this":
            return item.file.field_types(owner).get(
                text(receiver.child_by_field_name("field")),
                "",
            )
    return None


def search_terms(items: Iterable[Declaration]) -> list[str]:
    items = list(dict.fromkeys(items))
    # Prioritize the changed owners over ubiquitous names such as run() or execute().
    terms = [item.enclosing_type.name for item in items if item.enclosing_type]
    for item in items:
        terms.extend(type_name(base) for _, base in _bases(item.enclosing_type or item))
        for node in item.local_nodes():
            if node.type in CLASS_REFERENCES:
                terms.append(_named_class_reference(node))
            elif node.type in {"method_invocation", "method_reference"}:
                children_of_node = children(node)
                receiver = (
                    children_of_node[0]
                    if node.type == "method_reference" and children_of_node
                    else node.child_by_field_name("object")
                )
                if receiver:
                    name = _receiver_type(item, receiver, node)
                    terms.append(name if name is not None else text(receiver))
                else:
                    name = text(node.child_by_field_name("name"))
                    terms.extend(
                        scope
                        for imported in item.file.static_imports
                        for scope, _, member in [imported.rpartition(".")]
                        if member in {name, "*"}
                    )
    terms.extend(item.name for item in items if item.kind == "method")
    simple = (term.rsplit(".", 1)[-1] for term in terms)
    return list(
        dict.fromkeys(name for name in simple if name.isidentifier() and name not in _COMMON_TYPES)
    )


@dataclass(frozen=True)
class Edge:
    source: Declaration
    relationship: Relationship
    target: Declaration
    line: int


@dataclass(frozen=True)
class Path:
    root: Declaration
    related: Declaration
    edges: tuple[Edge, ...]


class JavaGraph:
    def __init__(self, files: Iterable[JavaFile]) -> None:
        types: dict[str, list[Declaration]] = defaultdict(list)
        self.members: dict[Declaration, list[Declaration]] = defaultdict(list)
        items = [item for file in files for item in file.declarations]
        for item in items:
            if item.is_type:
                types[item.qualified_name].append(item)
            elif item.owner:
                self.members[item.owner].append(item)
        self.types = dict(types)
        self.bases: dict[Declaration, list[tuple[Relationship, Declaration]]] = defaultdict(list)
        self.outgoing: dict[Declaration, list[Edge]] = defaultdict(list)
        self.incoming: dict[Declaration, list[Edge]] = defaultdict(list)
        self.seen: set[tuple[Declaration, Relationship, Declaration]] = set()
        self.ambiguous: dict[tuple[Declaration, int], set[Declaration]] = {}
        for item in items:
            for clause, base in _bases(item) if item.is_type else ():
                related = self._type(item, type_name(base))
                if related:
                    relation = (
                        Relationship.IMPLEMENTS
                        if clause == "super_interfaces"
                        else Relationship.EXTENDS
                    )
                    self.bases[item].append((relation, related))
                    self._add(item, relation, related, line(base))
        for item in items:
            if item.owner and item.owner.is_type:
                self._add(item, Relationship.DECLARED_IN, item.owner, line(item.node))
            for node in item.local_nodes():
                if node.type in _CALLS:
                    called = self._call(item, node)
                    self._add(item, Relationship.CALLS, called, line(node))
                    if called:
                        self._reference(item, called.enclosing_type, node)
                elif node.type == "method_reference":
                    parts = children(node)
                    if len(parts) == 2 and parts[1].type == "identifier":
                        receiver, member = parts
                        owner = self._object_type(item, receiver, node, 0)
                        if owner:
                            matches = list(self._methods(owner, text(member)))
                            referenced = self._unique_target(item, node, matches)
                            self._add(item, Relationship.METHOD_REFERENCE, referenced, line(node))
                            self._reference(item, owner, node)
                elif node.type in CLASS_REFERENCES:
                    self._reference(item, self._type(item, _named_class_reference(node)), node)
            if item.kind == "method" and item.owner:
                self._overrides(item)

    def _add(
        self,
        source: Declaration,
        relation: Relationship,
        target: Declaration | None,
        at: int,
    ) -> None:
        if target is None or target is source:
            return
        key = (source, relation, target)
        if key not in self.seen:
            self.seen.add(key)
            edge = Edge(source, relation, target, at)
            self.outgoing[source].append(edge)
            self.incoming[target].append(edge)

    def _reference(self, item: Declaration, target: Declaration | None, node: Node) -> None:
        owner = item.enclosing_type
        if target is not owner:
            self._add(item, Relationship.REFERENCES, target, line(node))
            if owner:
                self._add(owner, Relationship.REFERENCES, target, line(node))

    def _type(self, item: Declaration, name: str) -> Declaration | None:
        if not name or not all(part.isidentifier() for part in name.split(".")):
            return None
        file = item.file
        first, _, tail = name.partition(".")
        owner = item.enclosing_type
        while owner:
            nested = self.types.get(f"{owner.qualified_name}.{name}")
            if nested:
                return nested[0] if len(nested) == 1 else None
            owner = owner.owner

        explicit = [p for p in file.imports if p.rsplit(".", 1)[-1] == first]
        qualified = [f"{p}.{tail}" if tail else p for p in explicit]
        if not explicit:
            local = self.types.get(f"{file.package}.{name}" if file.package else name)
            if local:
                return local[0] if len(local) == 1 else None
            qualified = [name] if tail else []
            qualified.extend(f"{p[:-2]}.{name}" for p in file.imports if p.endswith(".*"))
        matches = [d for path in dict.fromkeys(qualified) for d in self.types.get(path, ())]
        return matches[0] if len(matches) == 1 else None

    def _ancestry(self, owner: Declaration) -> Iterator[Declaration]:
        queue = deque([owner])
        seen = {owner}
        while queue:
            for _, item in self.bases[queue.popleft()]:
                if item not in seen:
                    seen.add(item)
                    yield item
                    queue.append(item)

    def _methods(
        self,
        owner: Declaration,
        name: str,
        *,
        constructor: bool = False,
    ) -> Iterator[Declaration]:
        signature_owners: dict[tuple[str, ...], Declaration] = {}
        owners = (owner,) if constructor else chain([owner], self._ancestry(owner))
        for scope in owners:
            for member in self.members[scope]:
                if member.name != name or (member.kind == "constructor") != constructor:
                    continue
                if scope is not owner and "private" in member.modifiers:
                    continue
                signature = self._signature(member)
                previous = signature_owners.get(signature)
                if previous is not None and (
                    previous is scope or scope in self._ancestry(previous)
                ):
                    continue
                signature_owners[signature] = scope
                yield member

    def _signature(self, item: Declaration) -> tuple[str, ...]:
        result = []
        for param in item.parameters:
            base = param.replace("...", "[]").split("[", 1)[0]
            remaining = param[len(base) :].replace("...", "[]")
            named = self._type(item, base)
            explicit = {p for p in item.file.imports if p.rsplit(".", 1)[-1] == base}
            fallback = next(iter(explicit)) if len(explicit) == 1 else base
            result.append((named.qualified_name if named else fallback) + remaining)
        return tuple(result)

    def _overrides(self, item: Declaration) -> None:
        if not item.owner or {"static", "private"} & set(item.modifiers):
            return
        signature = self._signature(item)
        for ancestor in self._ancestry(item.owner):
            for parent in self.members[ancestor]:
                modifiers = set(parent.modifiers)
                if (
                    parent.kind != "method"
                    or parent.name != item.name
                    or {"static", "private", "final"} & modifiers
                    or self._signature(parent) != signature
                ):
                    continue
                if (
                    ancestor.kind != "interface"
                    and ancestor.file.package != item.file.package
                    and not {"public", "protected"} & modifiers
                ):
                    continue
                relation = (
                    Relationship.IMPLEMENTS_METHOD
                    if (ancestor.kind == "interface" and item.owner.kind != "interface")
                    else Relationship.OVERRIDES
                )
                self._add(item, relation, parent, line(item.node))

    def _call(self, item: Declaration, node: Node, nested: int = 0) -> Declaration | None:
        constructor = node.type == "object_creation_expression"
        owner = item.enclosing_type
        receiver = node.child_by_field_name("object")
        name = text(node.child_by_field_name("name"))
        if constructor:
            owner = self._type(item, type_name(node.child_by_field_name("type")))
            name = owner.name if owner else ""
        elif receiver and receiver.type == "super":
            owner = (
                next(
                    (
                        base
                        for kind, base in self.bases[owner]
                        if kind == Relationship.EXTENDS and base.kind == "class"
                    ),
                    None,
                )
                if owner
                else None
            )
        elif receiver and receiver.type != "this":
            owner = self._object_type(item, receiver, node, nested)
        count = len(children(node.child_by_field_name("arguments")))
        matches = (
            [
                method
                for method in self._methods(owner, name, constructor=constructor)
                if self._accepts_arity(method, count)
            ]
            if owner
            else []
        )
        if not matches and receiver is None and not constructor:
            for imported in item.file.static_imports:
                scope, _, member = imported.rpartition(".")
                if member in {name, "*"} and (static_owner := self._type(item, scope)):
                    matches.extend(
                        entry
                        for entry in self._methods(static_owner, name)
                        if "static" in entry.modifiers and self._accepts_arity(entry, count)
                    )
        return self._unique_target(item, node, matches)

    def _unique_target(
        self,
        item: Declaration,
        node: Node,
        matches: list[Declaration],
    ) -> Declaration | None:
        unique = set(matches)
        if len(unique) > 1:
            self.ambiguous[item, line(node)] = unique | self.ambiguous.get(
                (item, line(node)), set()
            )
        return next(iter(unique)) if len(unique) == 1 else None

    def _object_type(
        self,
        item: Declaration,
        receiver: Node,
        at: Node,
        nested: int,
    ) -> Declaration | None:
        if receiver.type == "this":
            return item.enclosing_type
        type_hint = _receiver_type(item, receiver, at)
        if type_hint is not None:
            return self._type(item, type_hint)
        if receiver.type == "object_creation_expression":
            return self._type(item, type_name(receiver.child_by_field_name("type")))
        if receiver.type == "method_invocation" and nested < 3:
            method = self._call(item, receiver, nested + 1)
            if method:
                return self._type(method, type_name(method.node.child_by_field_name("type")))
        if receiver.type in {"identifier", "field_access"} | CLASS_REFERENCES:
            return self._type(item, text(receiver))
        return None

    @staticmethod
    def _accepts_arity(item: Declaration, count: int) -> bool:
        return len(item.parameters) == count or (item.varargs and count >= len(item.parameters) - 1)

    def direct_paths(self, roots: Iterable[Declaration]) -> Iterator[Path]:
        for root in roots:
            for edge, related in self._neighbors(root, reverse=True):
                yield Path(root, related, (edge,))

    def indirect_paths(self, roots: Iterable[Declaration]) -> Iterator[Path]:
        for root in roots:
            first = self._neighbors(root, reverse=True)
            direct = {related for _, related in first}
            seen = set(direct) | {root}
            for edge, related in first:
                # Do not pull unrelated users of utilities reached through an outgoing link.
                follow_users = edge.target is root or edge.relationship not in {
                    Relationship.CALLS,
                    Relationship.METHOD_REFERENCE,
                    Relationship.REFERENCES,
                }
                for second, endpoint in self._neighbors(
                    related,
                    reverse=follow_users,
                ):
                    if endpoint not in seen:
                        seen.add(endpoint)
                        yield Path(root, endpoint, (edge, second))

    def _neighbors(
        self,
        item: Declaration,
        *,
        reverse: bool,
    ) -> list[tuple[Edge, Declaration]]:
        return [(edge, edge.target) for edge in self.outgoing[item]] + [
            (edge, edge.source)
            for edge in self.incoming[item]
            if edge.relationship != Relationship.DECLARED_IN
            and (
                reverse
                or edge.relationship
                not in {
                    Relationship.CALLS,
                    Relationship.METHOD_REFERENCE,
                    Relationship.REFERENCES,
                }
            )
        ]
