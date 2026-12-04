"""Interpretación prudente de las sondas: hipótesis con evidencia visible."""


def diagnose(health: dict) -> dict:
    def result(level, title, detail, action):
        return {"level": level, "title": title, "detail": detail, "action": action}

    if min(health.get("net_samples", 0), health.get("gw_samples", 0)) < 3:
        return result("unknown", "Recogiendo señales", "Esperando al menos tres sondas al router y a Internet.",
                      "El diagnóstico se actualiza automáticamente.")
    gw, net = health.get("rtt_gw"), health.get("rtt_net")
    loss = health.get("loss", 0)
    if gw is None:
        return result("warn", "El router no responde a ping",
                      "Puede ser un problema local o un router que filtra ICMP; no confirma un corte.",
                      "Comprueba la conexión Wi-Fi/cable y si puedes abrir el panel del router.")
    if gw >= 30:
        return result("warn", "Latencia elevada dentro de casa",
                      f"El router tarda {gw:.0f} ms. La conexión local podría estar congestionada.",
                      "Compara por cable o acércate al punto de acceso para aislar el problema.")
    if net is None or loss >= 10:
        return result("warn", "La sonda de Internet falla",
                      f"El router responde en {gw:.0f} ms; pérdida ICMP externa: {loss:.0f} %. Una sola sonda no permite atribuirlo al ISP.",
                      "Prueba varios sitios y compara desde otro dispositivo.")
    if health.get("bufferbloat", 0) >= 40:
        return result("warn", "Posible cola de tráfico",
                      f"La latencia supera en {health['bufferbloat']:.0f} ms el mínimo reciente. Es una señal, no una prueba de bufferbloat.",
                      "Pausa una descarga o subida y observa si baja la latencia.")
    if net >= 100 or health.get("jitter", 0) >= 25:
        return result("warn", "Respuesta externa irregular",
                      f"Internet: {net:.0f} ms; el router responde en {gw:.0f} ms.",
                      "Compara con otros destinos antes de atribuirlo al proveedor.")
    return result("ok", "Sin degradación en las sondas",
                  f"Router {gw:.0f} ms · Internet {net:.0f} ms · pérdida ICMP {loss:.0f} %.",
                  "Estas medidas describen este Mac y el destino de prueba; no toda la red.")
