"""Timing bounds. The inception skew matches the proxy and is not configurable."""

# Fixed clock-skew allowance the proxy subtracts from RRSIG inception.
INCEPTION_SKEW = 300

DEFAULT_RRSIG_VALIDITY = 7200
DEFAULT_TTL_CAP = 300
DEFAULT_DS_TTL = 3600

RRSIG_MIN = 900
RRSIG_MAX = 86400
TTL_MIN = 30
TTL_MAX = 86400
DS_TTL_MIN = 0
DS_TTL_MAX = 14 * 24 * 3600
