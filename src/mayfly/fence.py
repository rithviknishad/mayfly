"""Objects Mayfly puts around every instance, independent of the template.

Templates can't create or patch these kinds (see render.ALLOWED_KINDS), so a
caller can't widen their own fence.
"""

from __future__ import annotations

from . import LABEL_INSTANCE, LABEL_MANAGED
from .config import Config

INSTANCE_ROLE = "mayfly-instance"  # ClusterRole in systems.nix k8s/mayfly/rbac.yaml


def role_binding(cfg: Config, ns: str) -> dict:
    # Mayfly's reads and writes inside an instance namespace come from this
    # binding, not from a cluster-wide grant. The admission policy only lets
    # Mayfly create it in managed mf-* namespaces, pointing at this one role.
    return {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {"name": "mayfly", "namespace": ns, "labels": {LABEL_MANAGED: "true"}},
        "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": INSTANCE_ROLE},
        "subjects": [{"kind": "ServiceAccount", "name": "mayfly", "namespace": cfg.namespace}],
    }


def objects(cfg: Config, ns: str, ident: str) -> list[dict]:
    q = cfg.quota
    labels = {LABEL_MANAGED: "true", LABEL_INSTANCE: ident}
    sched = cfg.scheduling
    database_egress = []
    if cfg.database.host:
        # The shared Postgres, and nothing else in Mayfly's namespace.
        database_egress = [
            {
                "to": [
                    {
                        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": cfg.database.namespace}},
                        "podSelector": {"matchLabels": cfg.database.pod_labels},
                    }
                ],
                "ports": [{"protocol": "TCP", "port": cfg.database.port}],
            }
        ]
    return [
        {
            "apiVersion": "v1",
            "kind": "ResourceQuota",
            "metadata": {"name": "mayfly", "namespace": ns, "labels": labels},
            "spec": {
                "hard": {
                    "requests.cpu": q.requests_cpu,
                    "requests.memory": q.requests_memory,
                    "limits.memory": q.limits_memory,
                    "pods": str(q.pods),
                    "services.nodeports": "0",
                    "services.loadbalancers": "0",
                },
            },
        },
        {
            "apiVersion": "v1",
            "kind": "LimitRange",
            "metadata": {"name": "mayfly", "namespace": ns, "labels": labels},
            "spec": {
                "limits": [
                    {
                        "type": "Container",
                        "defaultRequest": {"cpu": q.default_request_cpu, "memory": q.default_request_memory},
                        "default": {"memory": q.default_limit_memory},
                    }
                ]
            },
        },
        {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "mayfly-fence", "namespace": ns, "labels": labels},
            "spec": {
                "podSelector": {},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [
                    # Pods of this instance talk to each other.
                    {"from": [{"podSelector": {}}]},
                    # The ingress controller (Traefik) reaches the instance.
                    {
                        "from": [
                            {
                                "namespaceSelector": {
                                    "matchLabels": {"kubernetes.io/metadata.name": sched.ingress_namespace}
                                }
                            }
                        ]
                    },
                ],
                "egress": [
                    {"to": [{"podSelector": {}}]},
                    # Cluster DNS.
                    {
                        "to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}}}],
                        "ports": [{"protocol": "UDP", "port": 53}, {"protocol": "TCP", "port": 53}],
                    },
                    # The internet (pip, registries, ABDM sandbox), but not the
                    # cluster, the LAN or the tailnet.
                    {"to": [{"ipBlock": {"cidr": "0.0.0.0/0", "except": sched.blocked_egress_cidrs}}]},
                    *database_egress,
                ],
            },
        },
    ]
