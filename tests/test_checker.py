import contextlib
import io
import itertools
import json
import subprocess
import sys
import unittest
from decimal import Decimal, getcontext
from pathlib import Path

from cvss_score_check import check_text, score_metrics, roundup_appendix_a, roundup_exact_decimal, naive_temporal_float_ceiling, severity_band, InputFormatError
from cvss_score_check.checker import decode_input_bytes, parse_lines
from cvss_score_check.cli import main
from cvss_score_check.scoring import CTX
from cvss_score_check.tables import BASE_ORDER, ALLOWED_VALUES, WEIGHT_E, WEIGHT_RL, WEIGHT_RC
from expected import VALID, FAIL

BASE = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'

def sample(name):
    return Path('samples', name + '.txt').read_text(encoding='utf-8')

def invoke(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = main(list(args))
    return rc, out.getvalue(), err.getvalue()

def invoke_module(*args):
    proc = subprocess.run([sys.executable, '-B', '-m', 'cvss_score_check', *args],
                          capture_output=True, text=True, check=False)
    return proc.returncode, proc.stdout, proc.stderr

class CheckerTests(unittest.TestCase):
    def test_base_scores_core_order_and_explicit_x(self):
        result = check_text('\n'.join(sample('valid').splitlines()[1:7]))
        self.assertEqual((result.vectors, result.errors), (6, 0))
        self.assertEqual([f.message for f in result.findings], [
            'computed Base score 9.8 -> Critical', 'computed Base score 10.0 -> Critical',
            'computed Base score 0.0 -> None', 'computed Base score 3.8 -> Low',
            'computed Base score 9.8 -> Critical', 'computed Base score 9.8 -> Critical'])
        self.assertEqual([f.check for f in check_text(BASE).findings], ['severity-band'])

    def test_first_examples_all_28(self):
        result = check_text(sample('examples'))
        self.assertEqual((result.vectors, result.errors, result.infos), (28, 0, 28))
        self.assertEqual(result.bands, {'None': 0, 'Low': 1, 'Medium': 10, 'High': 12, 'Critical': 5})

    def test_severity_band_edges_and_mismatch(self):
        self.assertEqual(check_text('\n'.join(sample('valid').splitlines()[7:14])).errors, 0)
        for score, band in [('0.0','None'), ('1.6','Low'), ('3.9','Low'), ('4.0','Medium'), ('6.9','Medium'), ('7.0','High'), ('8.9','High'), ('9.0','Critical')]:
            self.assertEqual(severity_band(Decimal(score)), band)
        line = sample('valid').splitlines()[11].replace('High', 'Medium')
        for bad in (line, line.replace('Medium', 'Severe'), line.replace('Medium', 'high')):
            self.assertEqual(check_text(bad).findings[-1].code, 'band-mismatch')
            self.assertIn("computed 'High'", check_text(bad).findings[-1].message)

    def test_temporal_scores_and_naive_float_ceiling(self):
        lines = sample('fail').splitlines()[10:13]
        for line in lines:
            finding = check_text(line).findings[0]
            self.assertEqual(finding.code, 'naive-float-ceiling')
            self.assertIn('matches a naive floating-point ceiling (spec Appendix A warns about this)', finding.message)
        self.assertEqual(check_text('\n'.join(sample('valid').splitlines()[17:20])).errors, 0)
        line = sample('valid').splitlines()[17].replace('8.7', '8.0')
        self.assertEqual(check_text(line).findings[0].code, 'score-mismatch')
        self.assertNotIn('naive', check_text(line).findings[0].message)
        self.assertEqual(check_text(BASE + '/E:H/RL:U/RC:C 9.7').findings[0].check, 'temporal-score')

    def test_base_score_mismatch(self):
        result = check_text(BASE + ' 9.1')
        self.assertEqual([f.code for f in result.findings], ['score-mismatch', 'computed-band'])
        self.assertIn('9.1 differs from computed Base score 9.8', result.findings[0].message)
        self.assertIn('9.8 -> Critical', result.findings[1].message)

    def test_vector_syntax_errors_all_branches(self):
        cases = [(BASE.replace('3.1','3.0'), 'unsupported-version'), (BASE.replace('3.1','4.0'), 'unsupported-version'),
                 (BASE.replace('3.1','2.0'), 'invalid-prefix'), ('BAD', 'invalid-prefix'), ('CVSS:3.1', 'missing-base-metric'),
                 (BASE.replace('/A:H',''), 'missing-base-metric'), (BASE + '/AV:N', 'duplicate-metric'),
                 (BASE.replace('AV:N','AV:Z'), 'unknown-value'), (BASE + '/E:Z', 'unknown-value'), (BASE + '/CR:Z', 'unknown-value'),
                 (BASE + '/XX:N', 'unknown-metric'), (BASE + '/AV', 'malformed-segment'), (BASE + '/AV:N:extra', 'malformed-segment'),
                 (BASE + '/', 'empty-segment'), (BASE.replace('/AC:L','//AC:L'), 'empty-segment')]
        for vector, code in cases:
            with self.subTest(vector=vector):
                result = check_text(vector + ' 9.8 Critical')
                self.assertIn(code, [f.code for f in result.findings])
                self.assertTrue(all(f.check == 'vector-syntax' and f.severity == 'error' for f in result.findings))
                if code == 'unknown-value': self.assertNotIn('missing-base-metric', [f.code for f in result.findings])
        self.assertEqual([f.code for f in check_text(BASE + '/AV:Z').findings], ['duplicate-metric', 'unknown-value'])

    def test_environmental_metrics_info_only(self):
        for suffix in ('/CR:H', '/CR:X', '/CR:H/RC:U'):
            result = check_text(BASE + suffix)
            self.assertEqual(result.errors, 0)
            self.assertEqual(result.findings[0].code, 'environmental-not-computed')
            self.assertEqual(len(result.findings), 2)
        self.assertNotIn('environmental-not-computed', [f.code for f in check_text(BASE + '/CR:H/AV:Z').findings])

    def test_roundup_exhaustive_2592_base_and_259200_temporal(self):
        scores, zero, diffs, drift = set(), 0, 0, []
        # Reconstruct the unrounded Base result to compare both rounding methods.
        from cvss_score_check.tables import WEIGHT_AV, WEIGHT_AC, WEIGHT_PR_U, WEIGHT_PR_C, WEIGHT_UI, WEIGHT_CIA
        D = Decimal
        for vals in itertools.product(*(sorted(ALLOWED_VALUES[k]) for k in BASE_ORDER)):
            m = dict(zip(BASE_ORDER, vals))
            base, _ = score_metrics(m)
            scores.add(base)
            zero += base == 0
            c, i, a = (WEIGHT_CIA[m[k]] for k in ('C','I','A'))
            mul, sub, add = CTX.multiply, CTX.subtract, CTX.add
            iss = sub(D(1), mul(mul(sub(D(1), c), sub(D(1), i)), sub(D(1), a)))
            impact = mul(D('6.42'), iss) if m['S'] == 'U' else sub(mul(D('7.52'), sub(iss,D('0.029'))), mul(D('3.25'), CTX.power(sub(iss,D('0.02')), D(15))))
            pr = WEIGHT_PR_U if m['S'] == 'U' else WEIGHT_PR_C
            exploit = mul(mul(mul(mul(D('8.22'),WEIGHT_AV[m['AV']]),WEIGHT_AC[m['AC']]),pr[m['PR']]),WEIGHT_UI[m['UI']])
            raw = add(impact, exploit)
            if m['S'] == 'C': raw = mul(D('1.08'), raw)
            if impact > 0:
                raw = min(raw, D(10))
                self.assertEqual(roundup_appendix_a(raw), roundup_exact_decimal(raw))
                self.assertEqual(base, roundup_appendix_a(raw))
            for e, rl, rc in itertools.product(WEIGHT_E, WEIGHT_RL, WEIGHT_RC):
                raw = mul(mul(mul(base, WEIGHT_E[e]), WEIGHT_RL[rl]), WEIGHT_RC[rc])
                exact = roundup_appendix_a(raw)
                diffs += exact != roundup_exact_decimal(raw)
                if exact != naive_temporal_float_ceiling(base, e, rl, rc): drift.append((base,e,rl,rc))
        self.assertEqual((len(scores), zero, diffs, len(drift)), (84, 96, 0, 228))
        self.assertEqual({x[0] for x in drift}, {D('10.0'),D('5.0'),D('2.5')})
        self.assertTrue(all(e in ('X','H') and rl in ('X','U') and rc == 'U' for _,e,rl,rc in drift))

    def test_decimal_context_isolation(self):
        m = dict(part.split(':') for part in BASE.split('/')[1:])
        expected = score_metrics(m), roundup_appendix_a(Decimal('9.20000000001'))
        old = getcontext().prec
        try:
            getcontext().prec = 2
            self.assertEqual((score_metrics(m), roundup_appendix_a(Decimal('9.20000000001'))), expected)
        finally:
            getcontext().prec = old

    def test_input_format_errors_and_empty_file(self):
        for text in ('', '# comment\n', ' \t# café\r\n'):
            result = check_text(text)
            self.assertEqual((result.vectors, result.errors), (0,0))
        self.assertEqual(decode_input_bytes((BASE+'\r\n').encode()), BASE+'\n')
        for raw in (b'\xef\xbb\xbf', b'\xff', b'\r', b'\x00', b'\x07', b'\x7f'):
            with self.subTest(raw=raw), self.assertRaises(InputFormatError): decode_input_bytes(raw)
        for line in (BASE+' 9.8 Critical # comment', *(BASE+' '+x for x in ('9.85','9','10.1','-0.1','09.8','abc'))):
            with self.subTest(line=line), self.assertRaises(InputFormatError): parse_lines(line)
        with self.assertRaises(InputFormatError): check_text('\ufeff'+BASE)

    def test_cli_options_and_exit_codes(self):
        for run in (invoke, invoke_module):
            for args in ((), ('--unknown',), ('--j', 'samples/valid.txt'),
                         ('missing-file',), ('tests/fixtures/bad_score.txt',),
                         ('--json','tests/fixtures/bad_score.txt'),
                         ('samples/valid.txt','tests/fixtures/bad_score.txt')):
                with self.subTest(entry=run.__name__, args=args):
                    rc, out, err = run(*args)
                    self.assertEqual((rc,out), (2,''))
                    self.assertTrue(err.startswith('cvss-score-check: '))
            self.assertIn("tests/fixtures/bad_score.txt:1: invalid stated score '9.85'", run('tests/fixtures/bad_score.txt')[2])
            for file, code, expected in [('valid',0,VALID),('fail',1,FAIL)]:
                self.assertEqual(run('--', 'samples/'+file+'.txt'), (code,expected,''))
            rc, out, err = run('--json','samples/valid.txt','samples/examples.txt')
            summary = json.loads(out)['summary']
            self.assertEqual((rc, err, summary['files'],summary['vectors'],summary['errors']), (0,'',2,48,0))
            rc, out, err = run('--json','samples/fail.txt')
            data = json.loads(out)
            self.assertEqual((rc, err, data['summary']['vectors'], data['summary']['errors'],data['summary']['infos']), (1,'',5,12,5))
            self.assertEqual(set(data['files'][0]['findings'][0]), {'file','line','check','severity','code','message'})

if __name__ == '__main__': unittest.main()
