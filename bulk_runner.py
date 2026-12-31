import asyncio
import contextvars
import json
import queue
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from inspect import signature
from threading import RLock

import requests

from proto_util import assemble_proto, aes_encrypt

from RishuXMaJor import (
    oauth, major_login, get_login_data, tcp_open_and_auth,
    tcp_heartbeat_loop, parse_proto, first, to_str, to_int,
    ok, info, warn, err,
)
from RishuxImp import TCP_HEARTBEAT_INTERVAL
import main as M

from craftland import (
    match_start_plain, find_udp_info, big_ints, room_match_id,
    DEFAULT_MAP, DEFAULT_CLIENT_VERSION, _dicts,
)

# ── Constants ───────────────────────────────────────────────────
DISCONNECT_OPCODES = ("0b00", "0c00", "1e00")

DEFAULT_UDP_INFO_TIMEOUT = 30.0
DEFAULT_RESTART_DELAY    = 4.0
DEFAULT_BATCH_SIZE       = 500      # ── 500 accounts per batch
DEFAULT_MATCHES_PER_ACC  = 20       # ── 20 matches per account (500 × 20 = 10k)
MAX_RETRIES_PER_MATCH    = 10       # ── retry each failed match 10x
MAX_CONSECUTIVE_FAILURES = 50       # ── safety valve per account

WORKSHOP_LIKE_HOST = "clientbp.ppmainecoonghj.com"
WORKSHOP_LIKE_URL  = f"https://{WORKSHOP_LIKE_HOST}/SendWorkshopLike"
WORKSHOP_LIKE_MODE = 53


# ── OAuth credential cache (open_id + access_token) ─────────────
_oauth_cache: dict = {}
_oauth_cache_lock = RLock()


def _send_workshop_like_sync(jwt, map_code, match_id):
    try:
        payload = assemble_proto({
            1: map_code,
            2: int(match_id),
            4: 12,
            5: WORKSHOP_LIKE_MODE,
            6: 30,
        })
        encrypted = aes_encrypt(payload)

        headers = {
            "Host":             WORKSHOP_LIKE_HOST,
            "User-Agent":       "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)",
            "Accept":           "*/*",
            "Accept-Encoding":  "deflate, gzip",
            "Authorization":    f"Bearer {jwt}",
            "X-GA":             "v1 1",
            "ReleaseVersion":   "OB56",
            "Content-Type":     "application/x-www-form-urlencoded",
            "X-Unity-Version":  "2018.4.12f1",
            "Content-Length":   str(len(encrypted)),
        }

        resp = requests.post(
            WORKSHOP_LIKE_URL,
            data=encrypted,
            headers=headers,
            timeout=20,
            verify=False,
        )

        preview = ""
        try:
            preview = resp.text[:200]
        except Exception:
            pass

        return resp.status_code == 200, resp.status_code, preview

    except Exception as e:
        return False, 0, str(e)


# ================================================================
# Context-aware stdout capture for UDP traffic
# ================================================================
_ORIGINAL_STDOUT = sys.stdout
_current_udp_log: "contextvars.ContextVar" = contextvars.ContextVar(
    "current_udp_log", default=None
)
_current_udp_buf: "contextvars.ContextVar" = contextvars.ContextVar(
    "current_udp_buf", default=None
)


class ContextualStdout:
    def write(self, s):
        log_fn = _current_udp_log.get()
        if log_fn is None:
            return _ORIGINAL_STDOUT.write(s)

        buf = _current_udp_buf.get() or ""
        buf += s
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            if line.strip():
                try:
                    log_fn(line)
                except Exception:
                    pass
        _current_udp_buf.set(buf)
        return len(s)

    def flush(self):
        log_fn = _current_udp_log.get()
        if log_fn is None:
            return _ORIGINAL_STDOUT.flush()
        buf = _current_udp_buf.get() or ""
        if buf.strip():
            try:
                log_fn(buf.strip())
            except Exception:
                pass
        _current_udp_buf.set("")

    def __getattr__(self, name):
        return getattr(_ORIGINAL_STDOUT, name)


if not isinstance(sys.stdout, ContextualStdout):
    sys.stdout = ContextualStdout()


# ================================================================
# Manager
# ================================================================
class BulkMatchManager:
    def __init__(
        self,
        batch_size: int = DEFAULT_BATCH_SIZE,
        matches_per_account: int = DEFAULT_MATCHES_PER_ACC,
        map_code: str = DEFAULT_MAP,
        udp_info_timeout: float = DEFAULT_UDP_INFO_TIMEOUT,
        restart_delay: float = DEFAULT_RESTART_DELAY,
    ):
        self.batch_size = batch_size
        self.matches_per_account = matches_per_account
        self.map_code = map_code
        self.udp_info_timeout = udp_info_timeout
        self.restart_delay = restart_delay
        self.send_like = True

        self.running = False
        self.accounts: list = []
        self.playing = 0          # concurrent matches in progress
        self.finished = 0         # total finished matches (CMD 103 received)
        self.like_success = 0     # successful workshop likes
        self.like_failed = 0      # failed workshop likes
        self.current_batch = 0
        self.total_batches = 0
        self.cycle = 0
        self._log_q: "queue.Queue[str]" = queue.Queue()
        self._thread = None

    def set_map_code(self, code: str):
        self.map_code = code

    # ── logging ────────────────────────────────────────────────
    def log(self, msg: str):
        ts = time.strftime("%H:%M:%S")
        self._log_q.put(f"[{ts}] {msg}")

    def log_stream(self):
        while True:
            try:
                line = self._log_q.get(timeout=1.0)
                yield f"data: {line}\n\n"
            except queue.Empty:
                yield ": keepalive\n\n"

    # ── stats ──────────────────────────────────────────────────
    def stats(self) -> dict:
        return {
            "playing":       self.playing,
            "finished":      self.finished,
            "accounts":      len(self.accounts),
            "running":       self.running,
            "map_code":      self.map_code,
            "current_batch": self.current_batch,
            "total_batches": self.total_batches,
            "cycle":         self.cycle,
            "send_like":     self.send_like,
            "like_success":  self.like_success,
            "like_failed":   self.like_failed,
        }

    # ── lifecycle ──────────────────────────────────────────────
    def start(self, accounts: list, map_code: str = None):
        if self.running:
            raise RuntimeError("already running")
        if map_code:
            self.map_code = map_code
        self.accounts = accounts
        self.playing = 0
        self.finished = 0
        self.like_success = 0
        self.like_failed = 0
        self.current_batch = 0
        self.total_batches = 0
        self.cycle = 0
        self.running = True
        self._thread = threading.Thread(target=self._run_sync, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False
        self.log("Stop requested — waiting for current matches to finish...")

    def _run_sync(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(self._run())
        except Exception as e:
            self.log(f"FATAL: {e}")
        finally:
            loop.close()
            self.running = False

    # ── orchestration (continuous cycles) ──────────────────────
    async def _run(self):
        total = len(self.accounts)
        self.total_batches = (total + self.batch_size - 1) // self.batch_size
        self.log(
            f"▶ Continuous run: {total} accounts, batch_size={self.batch_size}, "
            f"matches_per_account={self.matches_per_account}, "
            f"batches_per_cycle={self.total_batches}"
        )

        while self.running:
            self.cycle += 1
            self.log(f"╔═══════ CYCLE {self.cycle} START ═══════╗")

            for bi in range(self.total_batches):
                if not self.running:
                    break
                self.current_batch = bi + 1
                start = bi * self.batch_size
                batch = self.accounts[start:start + self.batch_size]
                target = len(batch) * self.matches_per_account
                self.log(
                    f"=== Batch {self.current_batch}/{self.total_batches} "
                    f"({len(batch)} accounts, target {target} matches) ==="
                )
                await self._run_batch(batch)
                self.log(f"=== Batch {self.current_batch} complete ===")

            if self.running:
                self.log(f"╚═══════ CYCLE {self.cycle} COMPLETE — restarting ═══════╝")

        self.log("RUN STOPPED")

    async def _run_batch(self, batch: list):
        workers = min(max(len(batch), 1), 256)
        executor = ThreadPoolExecutor(max_workers=workers)
        tasks = []
        for idx, acc in enumerate(batch):
            uid = _extract(acc, ("uid", "UID", "id", "ID", "account_id", "user_id"))
            pw  = _extract(acc, ("password", "PASSWORD", "pass", "PASS",
                                 "pw", "PW", "pwd", "PWD"))
            if not uid or not pw:
                self.log(f"[batch] skip invalid account #{idx}")
                continue
            tasks.append(self._account_worker(uid, pw, idx, executor))
        await asyncio.gather(*tasks, return_exceptions=True)
        executor.shutdown(wait=False)

    # ── per-account worker ─────────────────────────────────────
    async def _account_worker(self, uid, pw, idx, executor):
        """
        Infinite, OVERLAPPING match loop for one account.
        Stops this account when it finishes matches_per_account matches
        OR hits MAX_CONSECUTIVE_FAILURES.
        """
        finished_count = 0
        started_count = 0
        consecutive_failures = 0
        live_tasks: set = set()

        while finished_count < self.matches_per_account and self.running:
            if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                self.log(
                    f"[{idx}] ✖ Giving up — {consecutive_failures} "
                    f"consecutive failures (finished {finished_count})"
                )
                break

            started_count += 1
            match_no = started_count
            joined_evt = asyncio.Event()

            async def _run_and_count(match_no=match_no, joined_evt=joined_evt):
                nonlocal finished_count, consecutive_failures
                self.playing += 1
                try:
                    result = await self._run_with_retry(
                        uid, pw, idx, match_no, executor, joined_evt
                    )
                    if result == "finished":
                        finished_count += 1
                        self.finished += 1
                        consecutive_failures = 0
                        self.log(
                            f"[{idx}.{match_no}] ✅ Match finished "
                            f"({finished_count}/{self.matches_per_account})"
                        )
                    elif result == "udp_ended":
                        consecutive_failures += 1
                        self.log(f"[{idx}.{match_no}] ↻ UDP ended without CMD 103")
                    else:
                        consecutive_failures += 1
                        self.log(f"[{idx}.{match_no}] ✖ Match failed: {result}")
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    consecutive_failures += 1
                    self.log(f"[{idx}.{match_no}] ✖ Error: {e}")
                finally:
                    self.playing = max(0, self.playing - 1)

            t = asyncio.create_task(_run_and_count())
            live_tasks.add(t)
            t.add_done_callback(live_tasks.discard)

            joined_wait = asyncio.ensure_future(joined_evt.wait())
            try:
                await asyncio.wait(
                    {joined_wait, t}, return_when=asyncio.FIRST_COMPLETED
                )
            finally:
                if not joined_wait.done():
                    joined_wait.cancel()

            if not self.running:
                break
            await asyncio.sleep(self.restart_delay)

        if live_tasks:
            await asyncio.gather(*live_tasks, return_exceptions=True)

    # ── retry wrapper ──────────────────────────────────────────
    async def _run_with_retry(self, uid, pw, idx, match_no, executor, joined_evt):
        """
        Retry the whole match attempt up to MAX_RETRIES_PER_MATCH times.
        Setup failures (auth, tcp, no udp info, disconnect) are retried.
        A session that joined but ended without CMD 103 is NOT retried
        (the overlap loop will already have spawned the next match).
        """
        last_result = "unknown"
        for attempt in range(1, MAX_RETRIES_PER_MATCH + 1):
            try:
                result = await self._run_one_match(
                    uid, pw, idx, match_no, executor, joined_evt
                )
                if result == "finished":
                    return "finished"
                if result == "udp_ended":
                    # Joined, ended without CMD 103 → next cycle's match already spawned
                    return "udp_ended"
                last_result = result
                if attempt < MAX_RETRIES_PER_MATCH:
                    self.log(
                        f"[{idx}.{match_no}] ↻ Retry {attempt}/"
                        f"{MAX_RETRIES_PER_MATCH}: {result}"
                    )
                    await asyncio.sleep(2.0)
                else:
                    self.log(
                        f"[{idx}.{match_no}] ✖ Gave up after "
                        f"{MAX_RETRIES_PER_MATCH} attempts: {result}"
                    )
            except asyncio.CancelledError:
                raise
            except Exception as e:
                last_result = f"error: {e}"
                if attempt < MAX_RETRIES_PER_MATCH:
                    self.log(
                        f"[{idx}.{match_no}] ✖ Retry {attempt}/"
                        f"{MAX_RETRIES_PER_MATCH}: {e}"
                    )
                    await asyncio.sleep(2.0)
                else:
                    self.log(
                        f"[{idx}.{match_no}] ✖ Gave up after "
                        f"{MAX_RETRIES_PER_MATCH} attempts: {e}"
                    )
        return last_result

    # ── single-match flow ──────────────────────────────────────
    async def _run_one_match(self, uid, pw, idx, match_no, executor, joined_evt):
        tag = f"{idx}.{match_no}"
        loop = asyncio.get_event_loop()

        # 1. OAuth — cached (open_id + access_token)
        with _oauth_cache_lock:
            cached = _oauth_cache.get(uid)
        if cached:
            oid, at = cached
            used_cache = True
        else:
            oid, at = await loop.run_in_executor(executor, oauth, uid, pw)
            with _oauth_cache_lock:
                _oauth_cache[uid] = (oid, at)
            used_cache = False

        # 2. MajorLogin — if cached token rejected, refresh oauth and retry once
        try:
            jwt, sk, siv, acc_id, srv_t, kts = await loop.run_in_executor(
                executor, major_login, oid, at, "4"
            )
        except Exception as e:
            if used_cache:
                self.log(f"[{tag}] Cached oauth rejected ({e}) — refreshing")
                with _oauth_cache_lock:
                    _oauth_cache.pop(uid, None)
                oid, at = await loop.run_in_executor(executor, oauth, uid, pw)
                with _oauth_cache_lock:
                    _oauth_cache[uid] = (oid, at)
                jwt, sk, siv, acc_id, srv_t, kts = await loop.run_in_executor(
                    executor, major_login, oid, at, "4"
                )
            else:
                raise

        # 3. GetLoginData
        gld = await loop.run_in_executor(executor, get_login_data, jwt, oid, "4")
        online   = gld["online"]
        region   = gld["region"]
        nickname = gld.get("nickname")

        # 4. Build match-start
        ms = match_start_plain(acc_id, self.map_code)

        # 5. TCP + match-start
        writer, fr = await tcp_open_and_auth(
            online, sk, siv, jwt, acc_id, kts, region, ms,
            start_opcode="0e14",
        )
        if not writer:
            return "tcp_auth_failed"

        stop           = asyncio.Event()
        match_finished = asyncio.Event()
        hb = asyncio.create_task(
            tcp_heartbeat_loop(writer, sk, siv, stop, TCP_HEARTBEAT_INTERVAL)
        )

        found    = None
        room_mid = 0

        try:
            # 6. Wait for UDP info frame
            deadline = time.time() + self.udp_info_timeout
            while time.time() < deadline and self.running:
                if found:
                    break
                fm = await fr.next_frame(timeout=2)
                if not fm:
                    continue
                op, payload = fm

                if op.hex() in DISCONNECT_OPCODES:
                    return "disconnected"

                found = find_udp_info(payload, self.map_code)
                room_mid = room_mid or room_match_id(payload)

            if not found:
                return "no_udp_info"

            # 7. Close TCP, start UDP ping
            self.log(f"[{tag}] ⏹ TCP closed → starting UDP ping")
            stop.set()
            hb.cancel()
            try:
                writer.close()
            except Exception:
                pass

            match_id = found.get("match_id", 0) or room_mid
            if not match_id:
                return "no_match_id"

            host, port = M.parse_addr(found["server"])
            port = port or 10018

            def _on_event(ev, _evt=joined_evt):
                if ev == "joined":
                    _evt.set()

            kwargs = dict(
                host=host, port=port,
                key_hex=found["udp_key"], token="",
                player_id=int(acc_id), match_id=int(match_id),
                mask=found["mask"], variant53=True,
                extra448={
                    "device_fingerprint": self.map_code,
                    **({"player_name": nickname} if nickname else {}),
                },
            )
            _udp_params = signature(M.udp_session).parameters
            if "match_stop" in _udp_params:
                kwargs["match_stop"] = match_finished
            if "tcp_stop" in _udp_params:
                kwargs["tcp_stop"] = stop
            if "on_event" in _udp_params:
                kwargs["on_event"] = _on_event
            else:
                joined_evt.set()

            # ── UDP traffic capture ────────────────────────────
            self.log(
                f"[{tag}] 🔵 UDP session  server={host}:{port}  "
                f"key={found['udp_key'][:8]}…  mask={found['mask']}  "
                f"match_id={match_id}"
            )

            token = _current_udp_log.set(
                lambda m, _t=tag: self.log(f"[{_t}] 🔵 UDP: {m}")
            )
            _current_udp_buf.set("")
            try:
                await M.udp_session(**kwargs)
            finally:
                _current_udp_log.reset(token)
                _current_udp_buf.set("")
                joined_evt.set()

            if match_finished.is_set():
                self.log(
                    f"[{tag}] 🔵 UDP: CMD 103 received — match finished, "
                    f"no more UDP pings for this match"
                )

                # ── SendWorkshopLike after CMD 103 ──────────────
                if self.send_like:
                    self.log(
                        f"[{tag}] 👍 SendWorkshopLike → "
                        f"map={self.map_code}  match_id={match_id}"
                    )
                    try:
                        like_ok, like_status, like_body = await loop.run_in_executor(
                            executor, _send_workshop_like_sync,
                            jwt, self.map_code, match_id,
                        )
                        if like_ok:
                            self.like_success += 1
                            self.log(
                                f"[{tag}] ✓ Workshop like sent (HTTP {like_status}) "
                                f"[total: {self.like_success}]"
                            )
                        else:
                            self.like_failed += 1
                            self.log(
                                f"[{tag}] ✗ Workshop like failed "
                                f"(HTTP {like_status}): {like_body}"
                            )
                    except Exception as e:
                        self.like_failed += 1
                        self.log(f"[{tag}] ✗ Workshop like exception: {e}")

                return "finished"

            self.log(f"[{tag}] 🔵 UDP: session ended without CMD 103")
            return "udp_ended"

        finally:
            stop.set()
            try:
                await asyncio.wait_for(hb, timeout=2)
            except (Exception, asyncio.CancelledError):
                hb.cancel()
            try:
                writer.close()
            except Exception:
                pass


# ================================================================
# Helpers
# ================================================================
def _extract(acc: dict, keys):
    for k in keys:
        if k in acc and acc[k]:
            return str(acc[k])
    return None


def extract_accounts(data):
    if isinstance(data, list):
        return [a for a in data if isinstance(a, dict)]
    if isinstance(data, dict):
        for key in ("accounts", "users", "data", "list", "items"):
            if key in data and isinstance(data[key], list):
                return [a for a in data[key] if isinstance(a, dict)]
        if any(k in data for k in ("uid", "UID", "password", "PASSWORD")):
            return [data]
    return []