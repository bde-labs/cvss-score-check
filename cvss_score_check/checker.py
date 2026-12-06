import re
from decimal import Decimal
from .models import Finding, FileCheckResult, InputFormatError
from .scoring import score_metrics, severity_band, naive_temporal_float_ceiling
from .tables import ALLOWED_VALUES, BASE_ORDER, ENV_METRICS, TEMPORAL_ORDER, BAND_ORDER


def decode_input_bytes(raw: bytes, file: str = '<input>') -> str:
    if raw.startswith(b'\xef\xbb\xbf'):
        raise InputFormatError(f'{file}: UTF-8 BOM is not allowed')
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError as exc:
        raise InputFormatError(f'{file}: invalid UTF-8') from exc
    return normalize_text(text, file)

def normalize_text(text: str, file: str) -> str:
    if text.startswith('\ufeff'):
        raise InputFormatError(f'{file}: UTF-8 BOM is not allowed')
    text = text.replace('\r\n', '\n')
    if '\r' in text:
        raise InputFormatError(f'{file}: bare CR is not allowed')
    if re.search(r'[\x00-\x08\x0b-\x1f\x7f]', text):
        raise InputFormatError(f'{file}: ASCII control character is not allowed')
    return text

def parse_lines(text: str, file: str = '<input>') -> list[tuple[int, str, Decimal | None, str | None]]:
    text = normalize_text(text, file)
    result = []
    for number, line in enumerate(text.split('\n'), 1):
        line = line.strip(' \t')
        if not line or line.startswith('#'):
            continue
        tokens = re.split(r'[ \t]+', line)
        if len(tokens) > 3:
            raise InputFormatError(f'{file}:{number}: expected at most 3 tokens')
        score = None
        if len(tokens) >= 2:
            if not re.fullmatch(r'(?:[0-9]\.[0-9]|10\.0)', tokens[1]):
                raise InputFormatError(f"{file}:{number}: invalid stated score '{tokens[1]}'")
            score = Decimal(tokens[1])
        result.append((number, tokens[0], score, tokens[2] if len(tokens) == 3 else None))
    return result

def check_text(text: str, file: str = '<input>') -> FileCheckResult:
    lines = parse_lines(text, file)
    findings: list[Finding] = []
    bands = dict.fromkeys(BAND_ORDER, 0)
    vectors = 0
    for number, vector, stated, band in lines:
        def emit(check: str, severity: str, code: str, message: str) -> None:
            findings.append(Finding(file, number, check, severity, code, message))
        parts = vector.split('/')
        prefix = parts[0]
        if prefix in ('CVSS:3.0', 'CVSS:4.0'):
            emit('vector-syntax', 'error', 'unsupported-version', f"vector prefix '{prefix}' is not CVSS v3.1")
            continue
        if prefix != 'CVSS:3.1':
            emit('vector-syntax', 'error', 'invalid-prefix', f"invalid vector prefix '{prefix}'; expected 'CVSS:3.1'")
            continue
        start = len(findings)
        seen: set[str] = set()
        metrics: dict[str, str] = {}
        env = False
        for segment in parts[1:]:
            if not segment:
                emit('vector-syntax', 'error', 'empty-segment', "empty '/' segment in vector string")
            elif segment.count(':') != 1:
                emit('vector-syntax', 'error', 'malformed-segment', f"malformed metric segment '{segment}'; expected NAME:VALUE")
            else:
                name, value = segment.split(':', 1)
                if name not in ALLOWED_VALUES:
                    emit('vector-syntax', 'error', 'unknown-metric', f"unknown metric '{name}'")
                    continue
                duplicate = name in seen
                if duplicate:
                    emit('vector-syntax', 'error', 'duplicate-metric', f"duplicate metric '{name}'")
                else:
                    seen.add(name)
                    env |= name in ENV_METRICS
                if value not in ALLOWED_VALUES[name]:
                    emit('vector-syntax', 'error', 'unknown-value', f"unknown value '{value}' for metric '{name}'")
                elif not duplicate:
                    metrics[name] = value
        missing = [name for name in BASE_ORDER if name not in seen]
        if missing:
            emit('vector-syntax', 'error', 'missing-base-metric', f"missing required Base metric(s): {', '.join(missing)}")
        if len(findings) != start:
            continue
        vectors += 1
        if env:
            emit('vector-syntax', 'info', 'environmental-not-computed', 'Environmental score not computed')
        base, temporal = score_metrics(metrics)
        has_temporal = any(metrics.get(m, 'X') != 'X' for m in TEMPORAL_ORDER)
        active = temporal if has_temporal else base
        if stated is not None and stated != active:
            if has_temporal:
                message = f'stated score {stated} differs from computed Temporal score {temporal} (Base {base})'
                e, rl, rc = (metrics.get(m, 'X') for m in TEMPORAL_ORDER)
                drift = stated == naive_temporal_float_ceiling(base, e, rl, rc)
                if drift:
                    message += '; matches a naive floating-point ceiling (spec Appendix A warns about this)'
                emit('temporal-score', 'error', 'naive-float-ceiling' if drift else 'score-mismatch', message)
            else:
                emit('base-score', 'error', 'score-mismatch', f'stated score {stated} differs from computed Base score {base}')
        computed = severity_band(active)
        bands[computed] += 1
        label = f'Temporal score {temporal} (Base {base})' if has_temporal else f'Base score {base}'
        emit('severity-band', 'info', 'computed-band', f'computed {label} -> {computed}')
        if band is not None and band != computed:
            emit('severity-band', 'error', 'band-mismatch', f"stated severity band '{band}' differs from computed '{computed}' (score {active})")
    return FileCheckResult(file, vectors, sum(f.severity == 'error' for f in findings), sum(f.severity == 'info' for f in findings), bands, findings)
