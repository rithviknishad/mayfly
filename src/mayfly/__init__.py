"""Mayfly: ephemeral, TTL-reaped app instances on Kubernetes."""

__version__ = "0.1.0"

# Every label and annotation Mayfly writes lives under this prefix. The
# admission policy in systems.nix (k8s/mayfly/rbac.yaml) keys on the
# `managed` label, so renaming it is a coordinated change in both repos.
DOMAIN = "mayfly.rithviknishad.dev"
LABEL_MANAGED = f"{DOMAIN}/managed"
LABEL_TEMPLATE = f"{DOMAIN}/template"
LABEL_OWNER = f"{DOMAIN}/owner-hash"
LABEL_NAME = f"{DOMAIN}/name"
LABEL_INSTANCE = f"{DOMAIN}/instance"
LABEL_TOKEN = f"{DOMAIN}/token"
LABEL_STEP = f"{DOMAIN}/step"
LABEL_ACTION = f"{DOMAIN}/action"
ANN = DOMAIN  # annotation prefix, e.g. f"{ANN}/expires-at"
FIELD_MANAGER = "mayfly"
