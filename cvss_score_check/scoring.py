import math
from decimal import Context, Decimal, ROUND_CEILING, ROUND_HALF_UP
from .tables import WEIGHT_AV, WEIGHT_AC, WEIGHT_PR_U, WEIGHT_PR_C, WEIGHT_UI, WEIGHT_CIA, WEIGHT_E, WEIGHT_RL, WEIGHT_RC

CTX = Context(prec=60)
D = Decimal

def roundup_appendix_a(x: Decimal) -> Decimal:
    n = int(CTX.multiply(x, D('100000')).to_integral_value(rounding=ROUND_HALF_UP, context=CTX))
    value = CTX.divide(D(n), D('100000')) if n % 10000 == 0 else CTX.divide(D(n // 10000 + 1), D('10'))
    return value.quantize(D('0.1'), context=CTX)

def roundup_exact_decimal(x: Decimal) -> Decimal:
    return x.quantize(D('0.1'), rounding=ROUND_CEILING, context=CTX)

def naive_temporal_float_ceiling(base: Decimal, e: str, rl: str, rc: str) -> Decimal:
    value = (((float(base) * float(WEIGHT_E[e])) * float(WEIGHT_RL[rl])) * float(WEIGHT_RC[rc])) * 10.0
    return CTX.divide(D(math.ceil(value)), D('10')).quantize(D('0.1'), context=CTX)

def score_metrics(metrics: dict[str, str]) -> tuple[Decimal, Decimal]:
    mul, sub, add = CTX.multiply, CTX.subtract, CTX.add
    iss = sub(D(1), mul(mul(sub(D(1), WEIGHT_CIA[metrics['C']]), sub(D(1), WEIGHT_CIA[metrics['I']])), sub(D(1), WEIGHT_CIA[metrics['A']])))
    if metrics['S'] == 'U':
        impact = mul(D('6.42'), iss)
    else:
        impact = sub(mul(D('7.52'), sub(iss, D('0.029'))), mul(D('3.25'), CTX.power(sub(iss, D('0.02')), D(15))))
    pr = WEIGHT_PR_U if metrics['S'] == 'U' else WEIGHT_PR_C
    exploit = mul(mul(mul(mul(D('8.22'), WEIGHT_AV[metrics['AV']]), WEIGHT_AC[metrics['AC']]), pr[metrics['PR']]), WEIGHT_UI[metrics['UI']])
    total = add(impact, exploit)
    if metrics['S'] == 'C':
        total = mul(D('1.08'), total)
    base = D('0.0') if impact <= 0 else roundup_appendix_a(min(total, D(10)))
    temporal = roundup_appendix_a(mul(mul(mul(base, WEIGHT_E[metrics.get('E', 'X')]), WEIGHT_RL[metrics.get('RL', 'X')]), WEIGHT_RC[metrics.get('RC', 'X')]))
    return base, temporal

def severity_band(score: Decimal) -> str:
    if score == 0: return 'None'
    if score < 4: return 'Low'
    if score < 7: return 'Medium'
    if score < 9: return 'High'
    return 'Critical'
