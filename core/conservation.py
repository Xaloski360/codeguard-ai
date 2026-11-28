"""Gate de conservación: el parche no puede "arreglar" el código borrando funcionalidad.

Se compara con ``ast`` (sin ejecutar nada): funciones y clases por nombre calificado,
sus parámetros (los valores por defecto sí pueden cambiar) y la cantidad de sentencias.
"""

import ast
from collections import Counter
from collections.abc import Iterator

MIN_STATEMENT_RATIO = 0.5

_Definition = ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
_Key = tuple[str, str, str]  # (tipo, nombre calificado, parámetros)


def _parameters(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    args = node.args
    parts = [arg.arg for arg in args.posonlyargs]
    if parts:
        parts.append("/")
    parts += [arg.arg for arg in args.args]
    if args.vararg:
        parts.append(f"*{args.vararg.arg}")
    elif args.kwonlyargs:
        parts.append("*")
    parts += sorted(arg.arg for arg in args.kwonlyargs)  # su orden no afecta a quien llama
    if args.kwarg:
        parts.append(f"**{args.kwarg.arg}")
    return f"({', '.join(parts)})"


def _describe(node: _Definition) -> tuple[str, str]:
    if isinstance(node, ast.ClassDef):
        return "clase", ""
    kind = "función async" if isinstance(node, ast.AsyncFunctionDef) else "función"
    return kind, _parameters(node)


def _definitions(node: ast.AST, prefix: str = "") -> Iterator[_Key]:
    for child in ast.iter_child_nodes(node):
        if isinstance(child, _Definition):
            kind, parameters = _describe(child)
            name = f"{prefix}{child.name}"
            yield kind, name, parameters
            yield from _definitions(child, f"{name}.")
        else:
            yield from _definitions(child, prefix)


def _count_statements(tree: ast.AST) -> int:
    return sum(isinstance(node, ast.stmt) for node in ast.walk(tree))


def _explain(missing: _Key, patched: Counter[_Key]) -> str:
    kind, name, parameters = missing
    same_name = [key for key in patched if key[1] == name]
    if not same_name:
        return f"falta la {kind} '{name}'"
    new_kind, _, new_parameters = same_name[0]
    if new_kind != kind:
        return f"'{name}' pasa de {kind} a {new_kind}"
    if new_parameters != parameters:
        return f"'{name}' cambia sus parámetros de {parameters} a {new_parameters}"
    return f"falta una definición repetida de '{name}'"


def find_lost_functionality(original_code: str, patched_code: str) -> str | None:
    """Describe la funcionalidad perdida; None si se conserva.

    Ambos códigos deben ser sintácticamente válidos; si no se pueden analizar,
    se informa como pérdida para que el Quality Gate nunca apruebe a ciegas.
    """
    try:
        original = ast.parse(original_code.removeprefix("﻿"))
        patched = ast.parse(patched_code.removeprefix("﻿"))
        before = Counter(_definitions(original))
        after = Counter(_definitions(patched))
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        return f"no se pudo comparar la estructura ({type(error).__name__})"
    problems = [_explain(key, after) for key in before - after]
    total_before, total_after = _count_statements(original), _count_statements(patched)
    if total_after < total_before * MIN_STATEMENT_RATIO:
        problems.append(
            f"quedan {total_after} de {total_before} sentencias (mínimo "
            f"{MIN_STATEMENT_RATIO:.0%})"
        )
    return "; ".join(problems) or None
