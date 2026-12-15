function show(el, name) { el.innerHTML = "<b>" + name + "</b>"; }   // SAST008
function calc(x) { return eval(x); }                                 // SAST001
const { exec } = require("child_process");
function ls(dir) { exec("ls " + dir); }                              // SAST003
