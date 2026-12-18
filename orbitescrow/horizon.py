"""Stellar testnet access via Horizon + Friendbot, stdlib urllib only."""
import json
import urllib.error
import urllib.parse
import urllib.request

HORIZON_TESTNET = "https://horizon-testnet.stellar.org"
FRIENDBOT = "https://friendbot.stellar.org"


class HorizonError(RuntimeError):
    pass


def _request(url, data=None, timeout=90):
    body = None
    headers = {"Accept": "application/json", "User-Agent": "orbitescrow/0.1"}
    if data is not None:
        body = urllib.parse.urlencode(data).encode()
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:2000]
        raise HorizonError(f"HTTP {exc.code} from {url}: {detail}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HorizonError(
            f"cannot reach {url} ({exc}). Check network egress; "
            "offline commands (invoice, pay --offline, verify --horizon-json, "
            "demo) work without it."
        ) from exc


def fund_with_friendbot(address: str) -> dict:
    """Create+fund a testnet account with free test XLM (no real money)."""
    url = FRIENDBOT + "/?" + urllib.parse.urlencode({"addr": address})
    return _request(url)


def load_account(address: str, horizon: str = HORIZON_TESTNET) -> dict:
    return _request(f"{horizon}/accounts/{address}")


def next_sequence(address: str, horizon: str = HORIZON_TESTNET) -> int:
    return int(load_account(address, horizon)["sequence"]) + 1


def submit(envelope_b64: str, horizon: str = HORIZON_TESTNET) -> dict:
    return _request(f"{horizon}/transactions", data={"tx": envelope_b64})


def load_transaction(tx_hash: str, horizon: str = HORIZON_TESTNET) -> dict:
    return _request(f"{horizon}/transactions/{tx_hash}")


def load_operations(tx_hash: str, horizon: str = HORIZON_TESTNET) -> list:
    page = _request(f"{horizon}/transactions/{tx_hash}/operations?limit=200")
    return page.get("_embedded", {}).get("records", [])
