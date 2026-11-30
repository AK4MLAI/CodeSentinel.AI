import re
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import PurePosixPath

from tree_sitter import Language, Node, Parser
from tree_sitter_java import language

from codesentinel.context_resolver.models import Location, Side, Symbol

JAVA = Language(language())
TYPES = {
    "class_declaration": "class",
    "interface_declaration": "interface",
    "record_declaration": "record",
    "enum_declaration": "enum",
    "annotation_type_declaration": "annotation",
}
METHODS = {"method_declaration": "method", "constructor_declaration": "constructor"}
DECLARATIONS = TYPES | METHODS
_NESTED_SCOPE = set(DECLARATIONS) | {"lambda_expression", "class_body"}
COMMENTS = {"line_comment", "block_comment"}
CLASS_REFERENCES = {"type_identifier", "scoped_type_identifier", "annotation", "marker_annotation"}
_TEST = re.compile(r"@(?:[\w.]+\.)?(?:Test|ParameterizedTest|RepeatedTest|TestFactory)\b")
_LOG_LEVELS = {"trace", "debug", "info", "fine", "finer", "finest"}
_LOGGERS = {"org.slf4j.Logger", "org.apache.logging.log4j.Logger", "java.util.logging.Logger"}
_LOG_MESSAGE = re.compile(rb'"[^"\\%{}]*"')
_SENSITIVE_LOG = re.compile(rb"audit|security|metric|alert|password|credential|secret|token", re.I)


def walk(node: Node, *, stop_at: set[str] | None = None) -> Iterator[Node]:
    stack = [node]
    while stack:
        item = stack.pop()
        yield item
        if not stop_at or item.type not in stop_at:
            stack.extend(reversed(item.named_children))


def children(node: Node | None) -> list[Node]:
    return [child for child in node.named_children if child.type not in COMMENTS] if node else []


def text(node: Node | None) -> str:
    return (node.text or b"").decode("utf-8") if node else ""


def type_name(node: Node | None) -> str:
    if node is None:
        return ""
    if node.type == "generic_type":
        return type_name(node.named_children[0])
    if node.type == "array_type":
        return type_name(node.child_by_field_name("element")) + text(
            node.child_by_field_name("dimensions"),
        ).replace(" ", "")
    if node.type == "annotated_type":
        return type_name(children(node)[-1])
    return re.sub(r"\s+", "", text(node))


def line(node: Node) -> int:
    return node.start_point.row + 1


@dataclass(eq=False)
class Declaration:
    file: "JavaFile"
    node: Node
    owner: "Declaration | None"
    kind: str
    name: str
    parameters: tuple[str, ...]
    varargs: bool

    @property
    def qualified_name(self) -> str:
        scope = self.owner.qualified_name if self.owner else self.file.package
        return f"{scope}.{self.name}" if scope else self.name

    @property
    def display_name(self) -> str:
        if not self.is_type:
            return f"{self.qualified_name}({', '.join(self.parameters)})"
        return self.qualified_name

    @property
    def is_type(self) -> bool:
        return self.node.type in TYPES

    @property
    def enclosing_type(self) -> "Declaration | None":
        owner = self if self.is_type else self.owner
        while owner and not owner.is_type:
            owner = owner.owner
        return owner

    @property
    def modifiers(self) -> list[str]:
        node = next((child for child in children(self.node) if child.type == "modifiers"), None)
        return [child.type for child in node.children] if node else []

    def symbol(self) -> Symbol:
        modifiers = next((c for c in children(self.node) if c.type == "modifiers"), None)
        return Symbol(
            name=self.display_name,
            kind=self.kind,
            location=self.file.location(line(self.node)),
            end_line=self.node.end_point.row + 1,
            is_test=self.file.is_test or bool(_TEST.search(text(modifiers))),
        )

    def local_nodes(self) -> Iterator[Node]:
        for child in children(self.node):
            for root in children(child) if child.type == "class_body" else [child]:
                for node in walk(root, stop_at=_NESTED_SCOPE):
                    if node.type not in _NESTED_SCOPE:
                        yield node


@dataclass(frozen=True)
class Binding:
    name: str
    type_name: str
    start: int
    end: int


class JavaFile:
    def __init__(self, path: str, side: Side, source: bytes) -> None:
        self.path = path
        self.side = side
        self.lines = source.split(b"\n")
        self.tree = Parser(JAVA).parse(source)
        self.package = ""
        self.imports: list[str] = []
        self.static_imports: list[str] = []
        self.declarations: list[Declaration] = []
        self.bindings: dict[Declaration, list[Binding]] = {}
        self.fields: dict[Declaration, dict[str, str]] = {}
        path_object = PurePosixPath(path)
        self.is_test = bool(
            {"test", "tests"} & set(path_object.parts[:-1])
            or path_object.stem.endswith(("Test", "Tests", "TestCase"))
        )
        if self.tree.root_node.has_error:
            return
        for child in children(self.tree.root_node):
            if child.type == "package_declaration":
                self.package = text(children(child)[-1])
            elif child.type == "import_declaration":
                destination = (
                    self.static_imports
                    if any(part.type == "static" for part in child.children)
                    else self.imports
                )
                parts = children(child)
                destination.append(text(parts[0]) + (".*" if len(parts) > 1 else ""))
        self._collect(self.tree.root_node, None)

    def _collect(self, node: Node, owner: Declaration | None) -> None:
        for child in children(node):
            if child.type in DECLARATIONS:
                # Local and anonymous classes do not have a stable package-level name.
                if node.type not in {
                    "program",
                    "class_body",
                    "enum_body",
                    "enum_body_declarations",
                    "interface_body",
                    "annotation_type_body",
                }:
                    continue
                name = text(child.child_by_field_name("name"))
                params = children(child.child_by_field_name("parameters"))
                parameters = (
                    tuple(
                        _parameter_type(p)
                        for p in params
                        if p.type in {"formal_parameter", "spread_parameter"}
                    )
                    if child.type in METHODS
                    else ()
                )
                declaration = Declaration(
                    self,
                    child,
                    owner,
                    DECLARATIONS[child.type],
                    name,
                    parameters,
                    any(p.type == "spread_parameter" for p in params) and child.type in METHODS,
                )
                self.declarations.append(declaration)
                if declaration.is_type:
                    self._collect(child, declaration)
            elif child.type in {
                "class_body",
                "enum_body",
                "enum_body_declarations",
                "interface_body",
                "annotation_type_body",
            }:
                self._collect(child, owner)

    def location(self, at_line: int) -> Location:
        return Location(side=self.side, path=self.path, line=at_line)

    def field_types(self, owner: Declaration) -> dict[str, str]:
        if owner not in self.fields:
            fields = {}
            for node in owner.local_nodes():
                if node.type in {"field_declaration", "constant_declaration"}:
                    for var in node.children_by_field_name("declarator"):
                        fields[text(var.child_by_field_name("name"))] = type_name(
                            node.child_by_field_name("type"),
                        )
            self.fields[owner] = fields
        return self.fields[owner]

    def binding_type(self, declaration: Declaration, name: str, at: Node) -> str | None:
        if declaration not in self.bindings:
            self.bindings[declaration] = list(_bindings(declaration))
        for binding in reversed(self.bindings[declaration]):
            if binding.name == name and binding.start <= at.start_byte < binding.end:
                return binding.type_name
        return None

    def touched(self, changed_lines: set[int]) -> dict[Declaration, list[int]]:
        result: dict[Declaration, list[int]] = {}
        for at in sorted(changed_lines):
            parents: set[Declaration] = set()
            for item in reversed(self.declarations):
                if item not in parents and line(item.node) <= at <= item.node.end_point.row + 1:
                    result.setdefault(item, []).append(at)
                    owner = item.owner
                    while owner:
                        parents.add(owner)
                        owner = owner.owner
        return result

    def logging_tokens(self) -> tuple[list[bytes], list[bytes]]:
        raw: list[bytes] = []
        normalized: list[bytes] = []
        owners = {item.node: item for item in self.declarations}
        stack: list[tuple[Node, Declaration | None, bool]] = [
            (self.tree.root_node, None, False),
        ]
        while stack:
            node, declaration, ignore = stack.pop()
            if node.type in COMMENTS:
                continue
            declaration = owners.get(node, declaration)
            if declaration and node.type == "string_literal":
                ignore = _ordinary_log_message(node, declaration)
                if ignore:
                    normalized.append(b"<ordinary-log-message>")
            if node.children:
                stack.extend((child, declaration, ignore) for child in reversed(node.children))
            else:
                token = node.text or b""
                raw.append(token)
                if not ignore:
                    normalized.append(token)
        return raw, normalized


def _parameter_type(node: Node) -> str:
    if node.type == "spread_parameter":
        type_node = next(
            (
                child
                for child in children(node)
                if child.type not in {"modifiers", "variable_declarator"}
            ),
            None,
        )
        return type_name(type_node) + "..."
    return type_name(node.child_by_field_name("type")) + text(
        node.child_by_field_name("dimensions"),
    )


def _bindings(declaration: Declaration) -> Iterator[Binding]:
    for node in declaration.local_nodes():
        if node.type in {"formal_parameter", "spread_parameter"}:
            name_node = node.child_by_field_name("name")
            if node.type == "spread_parameter":
                var = next((c for c in children(node) if c.type == "variable_declarator"), None)
                name_node = var.child_by_field_name("name") if var else None
            scope = node.parent
            if scope is not None and scope.type == "formal_parameters":
                scope = scope.parent
            if scope is not None:
                yield Binding(text(name_node), _parameter_type(node), node.end_byte, scope.end_byte)
        elif node.type == "local_variable_declaration":
            scope = node.parent
            if scope is None:
                continue
            declared_type = type_name(node.child_by_field_name("type"))
            for var in node.children_by_field_name("declarator"):
                name = text(var.child_by_field_name("name"))
                inferred = declared_type
                if inferred == "var":
                    value = var.child_by_field_name("value")
                    inferred = (
                        type_name(value.child_by_field_name("type"))
                        if (value is not None and value.type == "object_creation_expression")
                        else ""
                    )
                yield Binding(name, inferred, var.end_byte, scope.end_byte)


def _ordinary_log_message(node: Node, declaration: Declaration) -> bool:
    arguments = node.parent
    call = arguments.parent if arguments else None
    statement = call.parent if call else None
    if (
        arguments is None
        or children(arguments) != [node]
        or call is None
        or call.type != "method_invocation"
        or statement is None
        or statement.type != "expression_statement"
    ):
        return False
    receiver = call.child_by_field_name("object")
    if receiver is None or receiver.type not in {"identifier", "field_access"}:
        return False
    explicit_field = receiver.type == "field_access"
    if explicit_field and text(receiver.child_by_field_name("object")) != "this":
        return False
    name = text(receiver.child_by_field_name("field") if explicit_field else receiver)
    if text(call.child_by_field_name("name")) not in _LOG_LEVELS or _SENSITIVE_LOG.search(
        name.encode("utf-8"),
    ):
        return False
    message = node.text or b""
    if not _LOG_MESSAGE.fullmatch(message) or _SENSITIVE_LOG.search(message):
        return False
    file = declaration.file
    owner = declaration.enclosing_type
    receiver_type = None if explicit_field else file.binding_type(declaration, name, call)
    if receiver_type is None and owner:
        receiver_type = file.field_types(owner).get(name)
    return receiver_type in _LOGGERS or (
        receiver_type == "Logger"
        and any(imported in _LOGGERS for imported in file.imports)
        and not any(item.is_type and item.name == "Logger" for item in file.declarations)
    )
