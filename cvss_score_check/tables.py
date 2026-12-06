from decimal import Decimal

BAND_ORDER = ("None", "Low", "Medium", "High", "Critical")
BASE_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
TEMPORAL_ORDER = ("E", "RL", "RC")
ENV_METRICS = ("CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA")
ALLOWED_VALUES = {k: frozenset(v) for k, v in {
    "AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC",
    "C": "HLN", "I": "HLN", "A": "HLN", "E": "XHFPU", "RL": "XUWTO", "RC": "XCRU",
    "CR": "XHML", "IR": "XHML", "AR": "XHML", "MAV": "XNALP", "MAC": "XLH",
    "MPR": "XNLH", "MUI": "XNR", "MS": "XUC", "MC": "XNLH", "MI": "XNLH", "MA": "XNLH",
}.items()}
def weights(values: dict[str, str]) -> dict[str, Decimal]:
    return {k: Decimal(v) for k, v in values.items()}
WEIGHT_AV = weights(dict(N="0.85", A="0.62", L="0.55", P="0.2"))
WEIGHT_AC = weights(dict(L="0.77", H="0.44"))
WEIGHT_PR_U = weights(dict(N="0.85", L="0.62", H="0.27"))
WEIGHT_PR_C = weights(dict(N="0.85", L="0.68", H="0.5"))
WEIGHT_UI = weights(dict(N="0.85", R="0.62"))
WEIGHT_CIA = weights(dict(H="0.56", L="0.22", N="0"))
WEIGHT_E = weights(dict(X="1", H="1", F="0.97", P="0.94", U="0.91"))
WEIGHT_RL = weights(dict(X="1", U="1", W="0.97", T="0.96", O="0.95"))
WEIGHT_RC = weights(dict(X="1", C="1", R="0.96", U="0.92"))
