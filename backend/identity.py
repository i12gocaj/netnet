"""Clasificación explicable: capacidades anunciadas y nombres, sin adivinar por OUI."""
import re

TYPE_LABELS = {
    "router": "Router", "phone": "Móvil / tablet", "laptop": "Portátil",
    "desktop": "Ordenador", "tv": "TV / reproductor", "speaker": "Altavoz",
    "printer": "Impresora", "console": "Consola", "bulb": "Iluminación",
    "iot": "IoT", "generic": "Sin identificar",
}


def classify(device) -> dict:
    def result(kind, confidence, reason):
        return {"type": kind, "label": TYPE_LABELS[kind],
                "confidence": confidence, "reason": reason}

    if device.is_gateway:
        return result("router", "alta", "Es la puerta de enlace de esta red")
    services = " ".join(device.services).lower()
    if re.search(r"_(?:ipp|ipps|printer)\._tcp", services):
        return result("printer", "alta", "Anuncia un servicio de impresión")
    text = f"{device.model or ''} {device.hostname or ''}".lower()
    rules = [
        ("phone", r"iphone|ipad|android|pixel|galaxy|oneplus|redmi|\bpoco\b"),
        ("laptop", r"macbook|thinkpad|laptop|notebook"),
        ("desktop", r"imac|macmini|mac mini|macpro|desktop|workstation|optiplex|escritorio"),
        ("tv", r"chromecast|roku|fire.?tv|apple.?tv|appletv|bravia|webos|smart.?tv|mibox|\btv\b|shield"),
        ("speaker", r"sonos|homepod|google home|nest (?:audio|mini|hub)|echo|alexa|speaker|denon|marantz"),
        ("console", r"playstation|xbox|nintendo"),
        ("bulb", r"bulb|bombilla|yeelight|\bhue\b|lifx|lamp"),
        ("router", r"router|gateway|ubiquiti|unifi|\bdeco\b|\borbi\b|\beero\b"),
        ("iot", r"raspberry|esp32|esp8266|tasmota|shelly|sonoff"),
    ]
    for kind, pattern in rules:
        if re.search(pattern, text):
            return result(kind, "media", "Coincidencia en el nombre o modelo anunciado")
    if "_sonos." in services:
        return result("speaker", "alta", "Anuncia el servicio Sonos")
    if "_googlecast." in services:
        return result("generic", "baja", "Google Cast puede ser un altavoz o una pantalla")
    if "_hap." in services or "_homekit." in services or "_miio." in services:
        return result("iot", "media", "Anuncia un servicio de hogar conectado")
    return result("generic", "baja", "Faltan señales para determinar el tipo de equipo")
