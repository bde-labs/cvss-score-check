from dataclasses import dataclass, asdict

class InputFormatError(ValueError):
    pass

@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    check: str
    severity: str
    code: str
    message: str

    def format_text(self) -> str:
        return f"{self.file}:{self.line} {self.check} {self.severity}: {self.message}"

    def to_dict(self) -> dict:
        return asdict(self)

@dataclass(frozen=True)
class FileCheckResult:
    file: str
    vectors: int
    errors: int
    infos: int
    bands: dict[str, int]
    findings: list[Finding]

    def format_summary_line(self) -> str:
        bands = ' '.join(f'{name}={count}' for name, count in self.bands.items())
        return f'{self.file} summary: vectors={self.vectors} errors={self.errors} bands {bands}'

    def to_dict(self) -> dict:
        return asdict(self)
