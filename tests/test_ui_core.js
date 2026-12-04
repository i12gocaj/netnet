"use strict";
const assert=require("node:assert/strict");
global.window={};require("../frontend/js/ui-core.js");
const {deviceName,FrameRenderer}=window.NetnetUI;
const mac="6e:63:b9:22:2d:5c";
for(const name of ["192.168.0.21",mac.toUpperCase(),"fe80::21",null])assert.equal(deviceName(name,mac),"Dispositivo 22:2d:5c");
assert.equal(deviceName("192.168.0.99",mac),deviceName("192.168.0.21",mac));
for(const name of ["Cafe","feed","Portátil","Dispositivo 22:2d:5c"])assert.equal(deviceName(name,mac),name);
assert.equal(deviceName("192.168.0.21",mac,"192.168.9.9"),"192.168.9.9");
assert.equal(deviceName("192.168.0.21",mac,"Mi móvil"),"Mi móvil");
let next=0,visible=true;
const frames=new Map(),draws=[];
const renderer=new FrameRenderer(data=>draws.push(data),{
  request:callback=>{frames.set(++next,callback);return next;},
  cancel:id=>frames.delete(id),visible:()=>visible,
});
const flush=()=>{const pending=[...frames.values()];frames.clear();for(const cb of pending)cb();};
for(let i=0;i<1000;i++)renderer.update({revision:i});
assert.equal(frames.size,1);flush();assert.deepEqual(draws,[{revision:999}]);
visible=false;
for(let i=1000;i<2000;i++)renderer.update({revision:i});
assert.equal(frames.size,0);assert.equal(draws.length,1);
visible=true;renderer.resume();assert.equal(frames.size,1);flush();assert.equal(draws.at(-1).revision,1999);
renderer.update({revision:2000});renderer.pause();assert.equal(frames.size,0);
renderer.resume();flush();assert.equal(draws.at(-1).revision,2000);
renderer.update({revision:2001});visible=false;flush();assert.equal(draws.at(-1).revision,2000);
visible=true;renderer.resume();flush();assert.equal(draws.at(-1).revision,2001);
console.log("shared names, coalescing, cancellation and hidden tab regressions ok");
