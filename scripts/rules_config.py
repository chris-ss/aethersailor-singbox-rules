"""Declarative configuration for Aethersailor -> sing-box SRS rule pipeline."""

from __future__ import annotations

from dataclasses import dataclass


UPSTREAM_OWNER = "Aethersailor"
UPSTREAM_REPO = "Custom_OpenClash_Rules"
UPSTREAM_BRANCH = "main"

SING_BOX_VERSION = "1.14.8"
SING_BOX_RULE_SET_SOURCE_VERSION = 3

# Official SagerNet/sing-box v1.14.8 release archives
SING_BOX_DOWNLOAD_URLS = {
    "linux-amd64": (
        f"https://github.com/SagerNet/sing-box/releases/download/"
        f"v{SING_BOX_VERSION}/sing-box-{SING_BOX_VERSION}-linux-amd64.tar.gz"
    ),
    "windows-amd64": (
        f"https://github.com/SagerNet/sing-box/releases/download/"
        f"v{SING_BOX_VERSION}/sing-box-{SING_BOX_VERSION}-windows-amd64.zip"
    ),
}

TARGET_OWNER = "chris-ss"
TARGET_REPO = "aethersailor-singbox-rules"
PUBLISH_BRANCH = "rules"


@dataclass(frozen=True)
class RuleSpec:
    upstream_filename: str
    output_filename: str
    kind: str  # "domain" or "classical"
    description: str

    @property
    def upstream_path(self) -> str:
        return f"rule/{self.upstream_filename}"

    @property
    def tag(self) -> str:
        return self.output_filename.removesuffix(".srs")


RULE_SPECS: tuple[RuleSpec, ...] = (
    RuleSpec(
        upstream_filename="Custom_Direct_Domain.yaml",
        output_filename="custom-direct-domain.srs",
        kind="domain",
        description="自定义直连域名",
    ),
    RuleSpec(
        upstream_filename="Custom_Direct_Classical_IP.yaml",
        output_filename="custom-direct-classical.srs",
        kind="classical",
        description="自定义直连 IP、源端口和目标端口",
    ),
    RuleSpec(
        upstream_filename="Custom_Proxy_Domain.yaml",
        output_filename="custom-proxy-domain.srs",
        kind="domain",
        description="自定义代理域名",
    ),
    RuleSpec(
        upstream_filename="Custom_Proxy_Classical_IP.yaml",
        output_filename="custom-proxy-classical.srs",
        kind="classical",
        description="自定义代理 Classical 规则",
    ),
    RuleSpec(
        upstream_filename="Custom_Port_Direct.yaml",
        output_filename="custom-port-direct.srs",
        kind="classical",
        description="非 80/443 目标端口规则",
    ),
    RuleSpec(
        upstream_filename="Steam_CDN_Domain.yaml",
        output_filename="steam-cdn-domain.srs",
        kind="domain",
        description="Steam CDN 域名",
    ),
    RuleSpec(
        upstream_filename="Steam_CDN_Classical_IP.yaml",
        output_filename="steam-cdn-classical.srs",
        kind="classical",
        description="Steam CDN IP 等 Classical 规则",
    ),
    RuleSpec("Tailscale_STUN.list", "tailscale-stun-ip.srs", "ip-list", "可选 Tailscale STUN 目标 IP"),
)
