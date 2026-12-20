/* Lightweight zero-dependency QR Code generator (Byte mode, EC Level M, versions 1-14)
   Embedded locally so X-Vault never leaks proxy URIs or TOTP secrets to external QR APIs. */
(function (global) {
  "use strict";

  const EXP = new Uint8Array(512);
  const LOG = new Uint8Array(256);
  for (let i = 0, x = 1; i < 255; i++) {
    EXP[i] = x;
    LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];

  function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return EXP[LOG[a] + LOG[b]];
  }

  function rsGenerator(degree) {
    let poly = [1];
    for (let i = 0; i < degree; i++) {
      const next = new Array(poly.length + 1).fill(0);
      for (let j = 0; j < poly.length; j++) {
        next[j] ^= poly[j];
        next[j + 1] ^= gfMul(poly[j], EXP[i]);
      }
      poly = next;
    }
    return poly;
  }

  function rsEncode(data, ecLen) {
    const gen = rsGenerator(ecLen);
    const out = new Uint8Array(ecLen);
    for (let i = 0; i < data.length; i++) {
      const factor = data[i] ^ out[0];
      out.copyWithin(0, 1);
      out[ecLen - 1] = 0;
      for (let j = 0; j < ecLen; j++) {
        out[j] ^= gfMul(gen[j + 1], factor);
      }
    }
    return out;
  }

  // [version]: [totalCodewords, ecPerBlock, blocksGroup1, dataPerBlockG1, blocksGroup2, dataPerBlockG2, alignCoords]
  // Error Correction Level L (higher capacity for long VLESS-REALITY URIs)
  const VERSIONS = {
    1:  [26,  7,  1, 19, 0, 0, []],
    2:  [44,  10, 1, 34, 0, 0, [6, 18]],
    3:  [70,  15, 1, 55, 0, 0, [6, 22]],
    4:  [100, 20, 1, 80, 0, 0, [6, 26]],
    5:  [134, 26, 1, 108, 0, 0, [6, 30]],
    6:  [172, 18, 2, 68, 0, 0, [6, 34]],
    7:  [196, 20, 2, 78, 0, 0, [6, 22, 38]],
    8:  [242, 24, 2, 97, 0, 0, [6, 24, 42]],
    9:  [292, 30, 2, 116, 0, 0, [6, 26, 46]],
    10: [346, 18, 2, 68, 2, 69, [6, 28, 50]],
    11: [404, 20, 4, 81, 0, 0, [6, 30, 54]],
    12: [466, 24, 2, 92, 2, 93, [6, 32, 58]],
    13: [532, 26, 4, 107, 0, 0, [6, 34, 62]],
    14: [581, 30, 3, 115, 1, 116, [6, 26, 46, 66]],
    15: [655, 22, 5, 87, 1, 88, [6, 26, 48, 70]],
    16: [733, 24, 5, 98, 1, 99, [6, 26, 50, 74]]
  };

  function utf8Bytes(str) {
    return new TextEncoder().encode(str);
  }

  function pickVersion(byteLen) {
    for (let v = 1; v <= 16; v++) {
      const info = VERSIONS[v];
      const dataCap = info[2] * info[3] + info[4] * info[5];
      const headerBits = 4 + (v < 10 ? 8 : 16);
      const maxBytes = Math.floor((dataCap * 8 - headerBits) / 8);
      if (byteLen <= maxBytes) return v;
    }
    return 16;
  }

  function makeCodewords(bytes, v) {
    const info = VERSIONS[v];
    const dataCap = info[2] * info[3] + info[4] * info[5];
    const bits = [];
    const pushBits = (val, len) => {
      for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };
    pushBits(0b0100, 4); // Byte mode
    pushBits(bytes.length, v < 10 ? 8 : 16);
    for (let i = 0; i < bytes.length; i++) pushBits(bytes[i], 8);
    const maxBits = dataCap * 8;
    for (let i = 0; i < 4 && bits.length < maxBits; i++) bits.push(0);
    while (bits.length % 8 !== 0) bits.push(0);
    const cw = [];
    for (let i = 0; i < bits.length; i += 8) {
      let b = 0;
      for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
      cw.push(b);
    }
    let pad = 0;
    while (cw.length < dataCap) {
      cw.push(pad % 2 === 0 ? 0xec : 0x11);
      pad++;
    }

    const ecPerBlock = info[1];
    const blocks = [];
    const ecs = [];
    let offset = 0;
    for (let i = 0; i < info[2]; i++) {
      const blk = cw.slice(offset, offset + info[3]);
      offset += info[3];
      blocks.push(blk);
      ecs.push(rsEncode(blk, ecPerBlock));
    }
    for (let i = 0; i < info[4]; i++) {
      const blk = cw.slice(offset, offset + info[5]);
      offset += info[5];
      blocks.push(blk);
      ecs.push(rsEncode(blk, ecPerBlock));
    }

    const result = [];
    const maxDataLen = Math.max(info[3], info[5]);
    for (let i = 0; i < maxDataLen; i++) {
      for (let b = 0; b < blocks.length; b++) {
        if (i < blocks[b].length) result.push(blocks[b][i]);
      }
    }
    for (let i = 0; i < ecPerBlock; i++) {
      for (let b = 0; b < ecs.length; b++) {
        result.push(ecs[b][i]);
      }
    }
    return result;
  }

  function buildMatrix(text) {
    const bytes = utf8Bytes(text);
    const v = pickVersion(bytes.length);
    const size = v * 4 + 17;
    const mat = Array.from({ length: size }, () => new Int8Array(size)); // 0 empty, 1 black, -1 white
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

    const setMod = (r, c, dark, fn) => {
      if (r < 0 || c < 0 || r >= size || c >= size) return;
      mat[r][c] = dark ? 1 : -1;
      if (fn) isFunc[r][c] = 1;
    };

    const drawFinder = (r0, c0) => {
      for (let r = -1; r <= 7; r++) {
        for (let c = -1; c <= 7; c++) {
          const rr = r0 + r, cc = c0 + c;
          if (rr < 0 || cc < 0 || rr >= size || cc >= size) continue;
          const onBorder = r === -1 || r === 7 || c === -1 || c === 7;
          const dark = !onBorder && (
            r === 0 || r === 6 || c === 0 || c === 6 ||
            (r >= 2 && r <= 4 && c >= 2 && c <= 4)
          );
          setMod(rr, cc, dark, true);
        }
      }
    };

    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
      setMod(6, i, i % 2 === 0, true);
      setMod(i, 6, i % 2 === 0, true);
    }

    // Alignment patterns
    const coords = VERSIONS[v][6];
    for (let i = 0; i < coords.length; i++) {
      for (let j = 0; j < coords.length; j++) {
        const r0 = coords[i], c0 = coords[j];
        if (isFunc[r0][c0]) continue;
        for (let dr = -2; dr <= 2; dr++) {
          for (let dc = -2; dc <= 2; dc++) {
            const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
            setMod(r0 + dr, c0 + dc, dark, true);
          }
        }
      }
    }

    // Reserve format & dark module
    for (let i = 0; i < 9; i++) {
      if (i !== 6) {
        isFunc[8][i] = 1;
        isFunc[i][8] = 1;
      }
    }
    for (let i = 0; i < 8; i++) {
      isFunc[8][size - 1 - i] = 1;
      isFunc[size - 1 - i][8] = 1;
    }
    setMod(size - 8, 8, true, true);

    // Version info for v >= 7
    if (v >= 7) {
      let rem = v;
      for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
      const bits = (v << 12) | rem;
      for (let i = 0; i < 18; i++) {
        const dark = ((bits >>> i) & 1) === 1;
        const a = size - 11 + (i % 3);
        const b = Math.floor(i / 3);
        setMod(b, a, dark, true);
        setMod(a, b, dark, true);
      }
    }

    // Place data bits with mask 0 ((r + c) % 2 === 0)
    const cw = makeCodewords(bytes, v);
    let bitIdx = 0;
    const totalBits = cw.length * 8;
    let upward = true;
    for (let right = size - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5;
      for (let step = 0; step < size; step++) {
        const r = upward ? size - 1 - step : step;
        for (let dx = 0; dx < 2; dx++) {
          const c = right - dx;
          if (isFunc[r][c]) continue;
          let bit = 0;
          if (bitIdx < totalBits) {
            bit = (cw[bitIdx >> 3] >>> (7 - (bitIdx & 7))) & 1;
            bitIdx++;
          }
          if ((r + c) % 2 === 0) bit ^= 1;
          mat[r][c] = bit ? 1 : -1;
        }
      }
      upward = !upward;
    }

    // Write format info for EC Level L (01) + Mask 0 (000) => 5-bit data = 0b01000
    const fmtData = 0b01000;
    let rem = fmtData;
    for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    const fmtBits = ((fmtData << 10) | rem) ^ 0x5412;
    for (let i = 0; i <= 5; i++) setMod(8, i, ((fmtBits >>> i) & 1) === 1, false);
    setMod(8, 7, ((fmtBits >>> 6) & 1) === 1, false);
    setMod(8, 8, ((fmtBits >>> 7) & 1) === 1, false);
    setMod(7, 8, ((fmtBits >>> 8) & 1) === 1, false);
    for (let i = 9; i < 15; i++) setMod(14 - i, 8, ((fmtBits >>> i) & 1) === 1, false);
    for (let i = 0; i < 8; i++) setMod(size - 1 - i, 8, ((fmtBits >>> i) & 1) === 1, false);
    for (let i = 8; i < 15; i++) setMod(8, size - 15 + i, ((fmtBits >>> i) & 1) === 1, false);

    return mat;
  }

  function renderToCanvas(canvas, text, pxSize) {
    const mat = buildMatrix(text);
    const n = mat.length;
    const quiet = 2;
    const total = n + quiet * 2;
    const scale = Math.max(3, Math.floor((pxSize || 220) / total));
    canvas.width = total * scale;
    canvas.height = total * scale;
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    ctx.fillStyle = "#111827";
    for (let r = 0; r < n; r++) {
      for (let c = 0; c < n; c++) {
        if (mat[r][c] === 1) {
          ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
        }
      }
    }
  }

  global.XVaultQR = { renderToCanvas };
})(window);
