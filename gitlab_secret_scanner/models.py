import hashlib
from dataclasses import dataclass, asdict


@dataclass
class Finding:
    rule_id: str
    description: str
    secret: str
    file: str
    line: int
    commit: str
    author: str
    date: str
    project_id: int
    project_path: str
    project_url: str

    def fingerprint(self) -> str:
        """Stable deduplication hash based on location and rule."""
        key = f"{self.project_id}:{self.file}:{self.line}:{self.rule_id}"
        return hashlib.sha256(key.encode()).hexdigest()

    def to_dict(self) -> dict:
        return asdict(self)
