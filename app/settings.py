"""設定の供給元と、設定オブジェクト（教材用。架空データ）。

供給元は3つ。
  repo      … アプリに同梱した settings.toml（レビュー済み）
  reviewed  … 運用担当者が API で登録した値（レビュー済み。repo の同じキーを上書きする）
  pipeline  … 外部のビルド工程が API で送ってくる値（BUILD_ で始まるキーだけ）
"""
import resolver

MAX_DEPTH = 6


class Vault:
    """署名用のダミー秘密値の入れ物。設定の値としては公開しない。"""

    def __init__(self, seal: str):
        self.seal = seal


class Settings:
    """要求ごとに1つ作る設定オブジェクト。conf.KEY で、解決済みの値を読める。"""

    def __init__(self, sources: dict[str, dict], variables: dict[str, str], seal: str):
        self._entries = {}
        for source in ("repo", "reviewed", "pipeline"):
            for key, raw in sources[source].items():
                self._entries[key] = (source, raw)
        self._variables = variables
        self._vault = Vault(seal)
        self._depth = 0

    def __getattr__(self, name: str):
        # 通常の属性が無いときだけ呼ばれる
        if name.startswith("_") or name not in self._entries:
            raise AttributeError(name)
        return self.resolve(name)

    def keys(self) -> list[str]:
        return sorted(self._entries)

    def source_of(self, key: str) -> str:
        return self._entries[key][0]

    def signing_key(self) -> bytes:
        """GET /api/signature だけが使う。"""
        return self._vault.seal.encode("utf-8")

    def resolve(self, key: str):
        source, raw = self._entries[key]
        if self._depth >= MAX_DEPTH:
            raise resolver.ResolveError("too_deep")
        self._depth += 1
        try:
            return resolver.evaluate(raw, source, self, self._variables)
        finally:
            self._depth -= 1
