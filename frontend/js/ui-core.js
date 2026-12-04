/* Identidad visible y cola de render, compartidas por todas las vistas. */
window.NetnetUI = (() => {
  function deviceName(name, mac, alias) {
    if (alias) return alias;
    const value = name || "";
    const address = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)
      || /^(?:[0-9a-f]{2}:){5}[0-9a-f]{2}$/i.test(value)
      || (value.includes(":") && /^[\da-f:]+$/i.test(value) && (value.includes("::") || value.split(":").length === 8));
    return !value || address ? "Dispositivo " + (mac || "").slice(-8).toLowerCase() : value;
  }

  class FrameRenderer {
    constructor(draw, {request = cb => requestAnimationFrame(cb), cancel = id => cancelAnimationFrame(id), visible = () => !document.hidden} = {}) {
      this.draw = draw; this.request = request; this.cancel = cancel; this.visible = visible;
      this.frame = null; this.latest = null;
    }
    update(value) {
      this.latest = value;
      if (this.frame !== null || !this.visible()) return;
      this.frame = this.request(() => {
        this.frame = null;
        if (this.visible() && this.latest !== null) this.draw(this.latest);
      });
    }
    pause() {
      if (this.frame !== null) this.cancel(this.frame);
      this.frame = null;
    }
    resume() { if (this.latest !== null) this.update(this.latest); }
  }
  return {deviceName, FrameRenderer};
})();
