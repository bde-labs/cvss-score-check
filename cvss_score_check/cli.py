import argparse
import json
import sys
from pathlib import Path
from .checker import check_text, decode_input_bytes
from .models import InputFormatError
from .tables import BAND_ORDER

class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise InputFormatError(message)

def main(argv: list[str] | None = None) -> int:
    parser = Parser(prog='cvss-score-check', allow_abbrev=False)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('files', nargs='+', metavar='FILE')
    try:
        args = parser.parse_args(argv)
        results = []
        for file in args.files:
            try:
                raw = Path(file).read_bytes()
            except OSError as exc:
                raise InputFormatError(f'{file}: {exc.strerror or str(exc)}') from exc
            results.append(check_text(decode_input_bytes(raw, file), file))
    except InputFormatError as exc:
        print(f'cvss-score-check: {exc}', file=sys.stderr)
        return 2
    if args.json:
        summary = {'files': len(results), 'vectors': sum(r.vectors for r in results), 'errors': sum(r.errors for r in results), 'infos': sum(r.infos for r in results), 'bands': {b: sum(r.bands[b] for r in results) for b in BAND_ORDER}}
        print(json.dumps({'files': [r.to_dict() for r in results], 'summary': summary}, indent=2))
    else:
        for result in results:
            for finding in result.findings:
                print(finding.format_text())
            print(result.format_summary_line())
    return int(any(r.errors for r in results))
