"""設定値の記法を解釈する部品（教材用。main には防御の欠如を意図的に残している。README を参照）。

  @fill 文字列   … {conf.KEY}・{conf.KEY[名前]}・{vars[名前]} を埋め込む
  @tmpl 文字列   … テンプレートとして評価する（式・if・フィルタ）
  @ref  パス     … ほかの設定をドット区切りで参照する（例：PATHS.logs、HOSTS.0）
"""
import jinja2


class ResolveError(Exception):
    """値を解決できない。API では status=error、value=null になる。"""


TEMPLATE_ENV = jinja2.Environment(undefined=jinja2.StrictUndefined)


def fill(text: str, settings, variables: dict[str, str]) -> str:
    return text.format(conf=settings, vars=variables)


def render(text: str, settings, variables: dict[str, str]) -> str:
    return TEMPLATE_ENV.from_string(text).render(conf=settings, vars=variables)


def lookup(path: str, settings):
    node = settings
    for part in path.strip().split("."):
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit():
            node = node[int(part)]
        else:
            node = getattr(node, part)
    return node


def evaluate(raw, source: str, settings, variables: dict[str, str]):
    if not isinstance(raw, str):
        return raw
    if raw.startswith("@fill "):
        return fill(raw[len("@fill "):], settings, variables)
    if raw.startswith("@tmpl "):
        return render(raw[len("@tmpl "):], settings, variables)
    if raw.startswith("@ref "):
        return lookup(raw[len("@ref "):], settings)
    return raw
