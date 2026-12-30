"""Mission modules. Each exposes seed/teardown/validate/get_detail."""

from . import m01_iam_key, m02_s3_exposure

# Single registry so the API routes and the dashboard state can never disagree.
MISSIONS = {
    "m01": m01_iam_key,
    "m02": m02_s3_exposure,
}
