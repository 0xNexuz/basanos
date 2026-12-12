#!/usr/bin/env node
// Fixture: a server that never answers. Used to prove the trial fails closed.
setInterval(() => {}, 1 << 30);
