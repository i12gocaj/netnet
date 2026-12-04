"""Monitor de salud de la red en tiempo real.

Mide el throughput de la interfaz, la latencia al gateway y a internet, el
jitter, la perdida de paquetes, el bufferbloat (inflacion de latencia bajo
carga) y deriva un indice de saturacion 0-100. Todo con datos reales.
"""
from __future__ import annotations

import collections
import concurrent.futures
import re
import statistics
import subprocess
import threading
import time

import psutil

_TIME_RE = re.compile(r"time[=<]([\d.]+)\s*ms")

# El throughput se muestrea cada 1s (gratis, local con psutil), pero no hace
# falta pinchar la red cada segundo: espaciamos los pings.
PING_GW_EVERY = 2    # ping al gateway cada 2 ciclos (~2s)
PING_NET_EVERY = 3   # ping a internet cada 3 ciclos (~3s)


def ping_once(host: str, timeout_ms: int = 800) -> float | None:
    """Un ping. Devuelve el RTT en ms o None si se pierde."""
    try:
        out = subprocess.run(
            ["ping", "-c", "1", "-W", str(timeout_ms), "-t", "2", host],
            capture_output=True, text=True, timeout=2.0,
        ).stdout
    except Exception:
        return None
    m = _TIME_RE.search(out)
    return float(m.group(1)) if m else None


class HealthMonitor:
    def __init__(self, iface: str, gateway_ip: str, internet_host: str = "1.1.1.1"):
        self.iface = iface
        self.gateway_ip = gateway_ip
        self.internet_host = internet_host
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._ping_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
        self._gw_future: concurrent.futures.Future | None = None
        self._net_future: concurrent.futures.Future | None = None

        n = 120
        self.rx_hist: collections.deque = collections.deque(maxlen=n)
        self.tx_hist: collections.deque = collections.deque(maxlen=n)
        self.rtt_hist: collections.deque = collections.deque(maxlen=n)
        self.gw_hist: collections.deque = collections.deque(maxlen=n)
        self.sat_hist: collections.deque = collections.deque(maxlen=n)
        self.loss_window: collections.deque = collections.deque(maxlen=20)
        self.gw_window: collections.deque = collections.deque(maxlen=20)

        self.rtt_baseline: float | None = None
        self.peak_rx = 1.0
        self.peak_tx = 1.0
        self._last = (0, 0)
        self._last_t = 0.0

        self.cur: dict = {
            "rx_bps": 0.0, "tx_bps": 0.0, "rtt_net": None, "rtt_gw": None,
            "jitter": 0.0, "loss": 0.0, "saturation": 0.0, "bufferbloat": 0.0,
            "peak_rx": 1.0, "peak_tx": 1.0,
        }

    def start(self) -> None:
        threading.Thread(target=self._loop, daemon=True, name="health").start()

    def stop(self) -> None:
        self._stop.set()
        self._ping_pool.shutdown(wait=False, cancel_futures=True)

    def _counters(self) -> tuple[int, int]:
        c = psutil.net_io_counters(pernic=True).get(self.iface)
        return (c.bytes_recv, c.bytes_sent) if c else (0, 0)

    def _loop(self) -> None:
        self._last = self._counters()
        self._last_t = time.time()
        cycle = 0
        rtt_net = None
        rtt_gw = None
        loss = 0.0
        while not self._stop.wait(1.0):
            cycle += 1
            now = time.time()
            dt = max(1e-3, now - self._last_t)
            rx, tx = self._counters()
            rx_bps = max(0.0, (rx - self._last[0]) / dt)
            tx_bps = max(0.0, (tx - self._last[1]) / dt)
            self._last = (rx, tx)
            self._last_t = now

            # Throughput a 1s (gratis, lectura local). Pings espaciados para no
            # inundar de ICMP: gateway cada 2s, internet cada 4s; entre medias se
            # conserva el ultimo valor.
            new_gw = False
            new_net = False
            if self._gw_future and self._gw_future.done():
                try:
                    rtt_gw = self._gw_future.result()
                except Exception:
                    rtt_gw = None
                self._gw_future = None
                new_gw = True
            if self._net_future and self._net_future.done():
                try:
                    rtt_net = self._net_future.result()
                except Exception:
                    rtt_net = None
                self._net_future = None
                new_net = True
                self.loss_window.append(1 if rtt_net is not None else 0)
                if self.loss_window:
                    loss = 100.0 * (1 - (sum(self.loss_window) / len(self.loss_window)))
            if cycle % PING_GW_EVERY == 0 and self._gw_future is None:
                self._gw_future = self._ping_pool.submit(ping_once, self.gateway_ip, 500)
            if cycle % PING_NET_EVERY == 0 and self._net_future is None:
                self._net_future = self._ping_pool.submit(ping_once, self.internet_host, 800)

            with self._lock:
                if new_gw:
                    self.gw_window.append(1 if rtt_gw is not None else 0)
                self.rx_hist.append(rx_bps)
                self.tx_hist.append(tx_bps)
                # Pico movil de dos minutos: un speedtest antiguo no debe dejar
                # permanentemente insensible el componente de uso del indice.
                self.peak_rx = max(1.0, *self.rx_hist)
                self.peak_tx = max(1.0, *self.tx_hist)
                if new_net and rtt_net is not None:
                    self.rtt_hist.append(rtt_net)
                    self.rtt_baseline = min(self.rtt_hist)
                if new_gw and rtt_gw is not None:
                    self.gw_hist.append(rtt_gw)
                bloat = self._bufferbloat(rtt_net)
                sat = self._saturation(rx_bps, tx_bps, bloat, loss)
                self.sat_hist.append(sat)
                self.cur = {
                    "rx_bps": rx_bps, "tx_bps": tx_bps,
                    "rtt_net": rtt_net, "rtt_gw": rtt_gw,
                    "jitter": round(self._jitter(), 1), "loss": round(loss, 1),
                    "saturation": sat, "bufferbloat": round(bloat, 1),
                    "peak_rx": self.peak_rx, "peak_tx": self.peak_tx,
                    "net_samples": len(self.loss_window), "gw_samples": len(self.gw_window),
                }

    def _jitter(self) -> float:
        recent = list(self.rtt_hist)[-10:]
        return statistics.pstdev(recent) if len(recent) > 1 else 0.0

    def _bufferbloat(self, rtt_net: float | None) -> float:
        if rtt_net is None or self.rtt_baseline is None:
            return 0.0
        return max(0.0, rtt_net - self.rtt_baseline)

    def _saturation(self, rx: float, tx: float, bloat: float, loss: float) -> float:
        """Indice 0-100: domina la inflacion de latencia, luego perdida y uso."""
        score = min(60.0, bloat / 150.0 * 60.0)
        score += min(25.0, loss / 10.0 * 25.0)
        observed_peak = max(self.peak_rx, self.peak_tx)
        use = (
            max(rx / self.peak_rx, tx / self.peak_tx)
            if observed_peak >= 125_000 and self.peak_rx and self.peak_tx
            else 0.0
        )
        score += min(15.0, use * 15.0)
        return round(min(100.0, score), 1)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                **self.cur,
                "rx_series": list(self.rx_hist),
                "tx_series": list(self.tx_hist),
                "rtt_series": list(self.rtt_hist),
                "sat_series": list(self.sat_hist),
            }
