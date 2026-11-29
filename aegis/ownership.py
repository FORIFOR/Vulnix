"""Asset ownership verification (DNS TXT / .well-known file) & scope confirmation.

Implements the beginner-friendly 5-step registration model:
  Step 1: Enter service URL (`https://stg.example.com` or hostname).
  Step 2: Verify ownership via DNS TXT (`_vulnix-verify.<host>`) or verification
          file (`https://<host>/.well-known/vulnix-verify.txt`).
  Step 3: Confirm target scope and prohibited actions (no production data exfil,
          no destructive writes, no DoS, no automatic redirect scope expansion).
  Step 4: Start safe L1 read-only diagnosis (ownership NEVER auto-approves L2).
  Step 5: Review evidence-backed results.
"""
from __future__ import annotations

import hashlib
import http.client
from html.parser import HTMLParser
import ipaddress
import ssl
import re
import shutil
import socket
import subprocess
import time
from typing import Callable
from urllib.parse import urlsplit

PROHIBITED_ACTIONS_SUMMARY = (
    "本番データの取得禁止",
    "他ユーザーへの影響・データ変更・削除禁止",
    "高負荷・DoS送信禁止",
    "リダイレクト先・外部サービスの自動スコープ追加禁止",
    "所有確認のみでのL2侵入実証（再現試験）の自動承認禁止",
)


def proof_file_matches(body: str | None, token: str) -> bool:
    """The verification file proves ownership only if one of its lines IS the
    token (not merely contains it, e.g. echoed back inside an error page)."""
    if not token:
        return False
    return any(line.strip().lstrip("\ufeff").strip() == token for line in str(body or "").splitlines())

def parse_service_target(raw_input: str, *, default_lab_port: int = 18081) -> dict:
    """Accept either a full URL (`https://stg.example.com/path`) or a
    hostname (`stg.example.com`) and return normalized target metadata."""
    cleaned = (raw_input or "").strip()
    if not cleaned:
        raise ValueError("有効なサービスURLまたはホスト名を入力してください")
    if "://" not in cleaned:
        is_local = cleaned.lower() in ("lab.test", "api.lab.test", "localhost", "127.0.0.1") or cleaned.lower().endswith(".lab.test")
        cleaned = ("http://" if is_local else "https://") + cleaned
    parts = urlsplit(cleaned)
    if parts.scheme not in ("http", "https"):
        raise ValueError("スキームは https または http のみ指定可能です")
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host or len(host) > 180 or " " in host or not re.match(r"^[a-z0-9.-]+$", host):
        raise ValueError("有効な対象ドメインまたはホスト名を入力してください")

    # A real service is identified by a DNS name. IP literals (and all-numeric
    # names that resolvers read as addresses) cannot carry a DNS/TLS ownership
    # proof and would bypass the resolver-side public-address check.
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip or not re.search(r"[a-z]", host.rsplit(".", 1)[-1]):
        raise ValueError("IPアドレスでは登録できません。対象のドメイン名（ホスト名）を入力してください")

    is_lab = host in ("lab.test", "api.lab.test") or host.endswith(".lab.test")
    scheme = "http" if is_lab else parts.scheme
    port = parts.port or (default_lab_port if is_lab else (443 if scheme == "https" else 80))
    service_url = f"{scheme}://{host}" + (f":{port}" if (scheme == "https" and port != 443) or (scheme == "http" and port != 80) else "")
    return {
        "host": host,
        "scheme": scheme,
        "port": int(port),
        "service_url": service_url,
        "target_url": f"{service_url}/",
        "is_local_lab": is_lab,
    }


OWNERSHIP_METHODS = ("dns_txt", "well_known", "meta_tag", "verification_code")
HTTP_PROOF_METHODS = ("well_known", "meta_tag", "verification_code")


def meta_tag_matches(body: str | None, token: str) -> bool:
    """Match an actual meta element with one exact proof name and content value."""
    if not token or not body:
        return False

    class _Verifier(HTMLParser):
        matched = False

        def __init__(self):
            super().__init__()
            self.stack = []
            self.body_seen = False
            self.invalid = False

        def handle_starttag(self, tag, attrs):
            if tag == "body":
                if "head" in self.stack:
                    self.invalid = True
                self.body_seen = True
            if tag == "head":
                if self.body_seen or self.stack not in ([], ["html"]):
                    self.invalid = True
                self.stack.append(tag)
                return
            if tag == "meta":
                if self.invalid or self.stack not in (["head"], ["html", "head"]):
                    return
                names = [v for k, v in attrs if k == "name"]
                contents = [v for k, v in attrs if k == "content"]
                if names == ["vulnix-verify"] and contents == [token]:
                    self.matched = True
                return
            if tag not in {"area", "base", "br", "col", "embed", "hr", "img", "input",
                           "link", "param", "source", "track", "wbr"}:
                self.stack.append(tag)

        def handle_endtag(self, tag):
            if tag in self.stack:
                if self.stack[-1] != tag:
                    self.invalid = True
                while self.stack:
                    if self.stack.pop() == tag:
                        break
            elif tag in {"html", "head", "body", "template"}:
                self.invalid = True

    parser = _Verifier()
    parser.feed(str(body))
    return parser.matched and not parser.invalid and "head" not in parser.stack


def challenge_for_host(host: str, salt: str = "vulnix-ownership-v1") -> dict:
    digest = hashlib.sha256(f"{salt}:{host.lower()}".encode("utf-8")).hexdigest()[:24]
    token = f"vulnix-verify={digest}"
    lower = host.lower()
    return {
        "token": token,
        "dns_txt_name": f"_vulnix-verify.{lower}",
        "dns_txt_value": token,
        "well_known_url": f"https://{lower}/.well-known/vulnix-verify.txt",
        "well_known_content": token,
        "meta_tag_url": f"https://{lower}/",
        "meta_tag_name": "vulnix-verify",
        "meta_tag_content": token,
        "meta_tag_html": f'<meta name="vulnix-verify" content="{token}">',
        "code": token,
    }


def default_dns_txt_lookup(txt_domain: str) -> list[str]:
    try:
        proc = subprocess.run(
            # trailing dot: the name is absolute, resolver search domains must not apply
            ["nslookup", "-q=txt", txt_domain.rstrip(".") + "."],
            capture_output=True, text=True, timeout=5,
        )
        return [proc.stdout] if proc.returncode == 0 else []
    except Exception:
        return []


_SYSTEM_DNS_TXT_LOOKUP = default_dns_txt_lookup
DNS_TXT_UNAVAILABLE = ("この環境では DNS TXT による所有確認を利用できません。"
                       "検証ファイルなど別の方法を選んでください")


def dns_txt_available() -> bool:
    """True when a TXT lookup can actually run here: the system resolver tool is
    installed, or a resolver was put in place of it. Without one a check could only
    say "token not found", which reads like a failed proof."""
    return default_dns_txt_lookup is not _SYSTEM_DNS_TXT_LOOKUP or shutil.which("nslookup") is not None


# Address ranges that `ipaddress.is_global` accepts but that carry an embedded
# IPv4 destination (NAT64, 6to4, Teredo): the real target could be private.
_EMBEDDED_V4_NETS = tuple(ipaddress.ip_network(n) for n in (
    "64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32",
    "::/96",        # IPv4-compatible (deprecated), e.g. ::127.0.0.1
    "fec0::/10",    # site-local (deprecated)
))


def public_address(raw: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The normalized address if it is a publicly routable unicast address, else None."""
    try:
        ip = ipaddress.ip_address(str(raw).split("%")[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif any(ip in n for n in _EMBEDDED_V4_NETS):
            return None
    return ip if ip.is_global and not ip.is_multicast else None


def resolve_public_addresses(host: str) -> list[str]:
    """Resolve once and require EVERY address to be public. Raises ValueError."""
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as e:
        raise ValueError(f"ホスト名を解決できません: {host}") from e
    out: list[str] = []
    for info in infos:
        ip = public_address(info[4][0])
        if ip is None:
            raise ValueError(f"{host} は公開アドレスに解決されないため、検証ファイルを取得しません")
        if str(ip) not in out:
            out.append(str(ip))
    if not out:
        raise ValueError(f"ホスト名を解決できません: {host}")
    return out


def fetch_proof_file_pinned(host: str, address: str, *, path: str = "/.well-known/vulnix-verify.txt",
                            timeout: float = 5.0, max_bytes: int = 2048) -> str:
    """GET the proof file over TLS from exactly `address`, verifying the certificate
    for `host`. The name is NOT resolved again here, so the address that was
    checked is the address that is contacted (no DNS-rebinding window), and a
    redirect is simply a non-200 answer (never followed)."""
    if public_address(address) is None:
        raise ValueError(f"{address} は公開アドレスではないため、検証ファイルを取得しません")
    sock = socket.create_connection((address, 443), timeout=timeout)
    try:
        tls = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
    except Exception:
        sock.close()
        raise
    conn = http.client.HTTPConnection(host, 443, timeout=timeout)
    conn.sock = tls
    try:
        conn.request("GET", path, headers={"Host": host, "User-Agent": "vulnix-ownership-verifier/1.0"})
        resp = conn.getresponse()
        return resp.read(max_bytes).decode("utf-8", "replace") if resp.status == 200 else ""
    finally:
        conn.close()


def default_well_known_fetcher(url: str) -> str:
    """Resolve once, validate every address, then fetch the requested path from
    the validated address."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    path = parts.path or "/"
    if parts.query:
        path = f"{path}?{parts.query}"
    addresses = resolve_public_addresses(host)
    max_bytes = 2048 if path == "/.well-known/vulnix-verify.txt" else 65536
    return fetch_proof_file_pinned(host, addresses[0], path=path, max_bytes=max_bytes)  # pragma: no cover - live network


def _txt_values(record: str) -> list[str]:
    """TXT strings in one lookup result: the quoted strings of resolver output
    (`name text = "value"`), or the record itself when it is already a bare value."""
    quoted = re.findall(r'"([^"]*)"', str(record))
    return quoted if quoted else [str(record).strip()]


def verify_ownership_challenge(
    host: str,
    method: str,
    *,
    expected_token: str | None = None,
    txt_lookup: Callable[[str], list[str]] | None = None,
    http_fetcher: Callable[[str], str] | None = None,
) -> dict:
    """Verify domain/service management authority via `dns_txt` or `well_known`."""
    chal = challenge_for_host(host)
    token = expected_token or chal["token"]
    now = time.time()

    if method == "dns_txt":
        lookup = txt_lookup or default_dns_txt_lookup
        records = lookup(chal["dns_txt_name"])
        # A TXT string has to EQUAL the token. Substring matching over raw resolver
        # output would accept the token appearing anywhere (another record, a comment).
        matched = any(token == value for r in records for value in _txt_values(r))
        return {
            "verified": matched,
            "method": "dns_txt",
            "checked_target": chal["dns_txt_name"],
            "expected_token": token,
            "verified_at": now if matched else None,
            "detail": (
                f"DNS TXT ({chal['dns_txt_name']}) で検証トークンを確認しました。"
                if matched
                else f"DNS TXT ({chal['dns_txt_name']}) に検証トークン `{token}` が見つかりませんでした。"
            ),
        }

    if method == "well_known":
        fetcher = http_fetcher or default_well_known_fetcher
        try:
            body = fetcher(chal["well_known_url"])
        except Exception as e:
            return {
                "verified": False,
                "method": "well_known",
                "checked_target": chal["well_known_url"],
                "expected_token": token,
                "verified_at": None,
                "detail": f"検証ファイル ({chal['well_known_url']}) の取得に失敗しました: {e}",
            }
        matched = proof_file_matches(body, token)
        return {
            "verified": matched,
            "method": "well_known",
            "checked_target": chal["well_known_url"],
            "expected_token": token,
            "verified_at": now if matched else None,
            "detail": (
                f"検証ファイル ({chal['well_known_url']}) で検証トークンを確認しました。"
                if matched
                else f"検証ファイル ({chal['well_known_url']}) の内容に `{token}` が含まれていません。"
            ),
        }

    if method == "meta_tag":
        fetcher = http_fetcher or default_well_known_fetcher
        target_url = chal["meta_tag_url"]
        try:
            body = fetcher(target_url)
        except Exception as e:
            return {
                "verified": False,
                "method": "meta_tag",
                "checked_target": target_url,
                "expected_token": token,
                "verified_at": None,
                "detail": f"トップページ ({target_url}) の取得に失敗しました: {e}",
            }
        matched = meta_tag_matches(body, token)
        return {
            "verified": matched,
            "method": "meta_tag",
            "checked_target": target_url,
            "expected_token": token,
            "verified_at": now if matched else None,
            "detail": (
                f"トップページ ({target_url}) の meta タグで検証トークンを確認しました。"
                if matched
                else f"トップページ ({target_url}) に `<meta name=\"vulnix-verify\" content=\"{token}\">` が見つかりませんでした。"
            ),
        }

    if method == "verification_code":
        # 管理画面にコードを貼るだけでは所有証明にならない。貼ったコードが
        # 公開トップページの meta タグに反映されていることを検証する。
        result = verify_ownership_challenge(
            host,
            "meta_tag",
            expected_token=token,
            txt_lookup=txt_lookup,
            http_fetcher=http_fetcher,
        )
        result["method"] = "verification_code"
        result["detail"] = (
            "管理画面に設定された検証コードを公開ページで確認しました。"
            if result["verified"]
            else "管理画面の検証コードが公開ページに反映されていません。" + result["detail"]
        )
        return result

    raise ValueError(f"method must be one of {OWNERSHIP_METHODS}")
