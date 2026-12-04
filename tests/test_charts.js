"use strict";

global.window = { devicePixelRatio: 1 };
require("../frontend/js/charts.js");

let clears = 0;
let strokes = 0;
const gradient = { addColorStop() {} };
const ctx = {
  setTransform() {},
  clearRect() { clears += 1; },
  beginPath() {},
  moveTo() {},
  lineTo() {},
  closePath() {},
  fill() {},
  stroke() { strokes += 1; },
  arc() {},
  save() {},
  restore() {},
  createLinearGradient() { return gradient; },
};
const canvas = {
  width: 320,
  height: 64,
  getBoundingClientRect() { return { width: 320, height: 64 }; },
  getContext() { return ctx; },
};

window.Charts.dualSpark(canvas, [1, 2, 3], [3, 2, 1]);
if (clears !== 1 || strokes !== 2) {
  throw new Error(`dualSpark regression: clears=${clears}, strokes=${strokes}`);
}
console.log("chart regression ok");

// Retina + canvas oculto: no convertir píxeles físicos en medidas CSS ni
// reservar memoria. Antes, dos actualizaciones crecían de 320x64 a 5120x1024.
window.devicePixelRatio=2;
let visible=false, reads=0;
const retina={width:320,height:64,
  getBoundingClientRect:()=>visible?{width:320,height:64}:{width:0,height:0},
  getContext:()=>{reads++;return ctx;}};
for(let i=0;i<100;i++) {
  window.Charts.gauge(retina,20);window.Charts.dualSpark(retina,[1,2],[2,1]);
}
if(retina.width!==320 || retina.height!==64 || reads!==0)throw new Error("Canvas oculto crece o se dibuja");
visible=true;
for(let i=0;i<100;i++)window.Charts.dualSpark(retina,[1,2],[2,1]);
if(retina.width!==640 || retina.height!==128)throw new Error("Dimensiones Retina inestables");
console.log("hidden/visible Retina regression ok");
