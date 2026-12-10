/**
 * VaultX — Pure Zero-Dependency Local ISO/IEC 18004 QR Code SVG Generator
 * Byte Mode, Error Correction Level M (15% recovery), Versions 1..10 (up to 213 UTF-8 bytes).
 * Runs 100% locally in the browser so Authy / TOTP secrets NEVER touch external QR APIs.
 */

// GF(256) with primitive polynomial 0x11d (x^8 + x^4 + x^3 + x^2 + 1)
const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
    let x = 1;
    for (let i = 0; i < 255; i++) {
        GF_EXP[i] = x;
        GF_LOG[x] = i;
        x <<= 1;
        if (x & 0x100) x ^= 0x11d;
    }
    for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

function gfMul(a, b) {
    if (a === 0 || b === 0) return 0;
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
}

function rsGeneratorPoly(degree) {
    let poly = new Uint8Array([1]);
    for (let i = 0; i < degree; i++) {
        const next = new Uint8Array(poly.length + 1);
        const factor = GF_EXP[i];
        for (let j = 0; j < poly.length; j++) {
            next[j] ^= poly[j];
            next[j + 1] ^= gfMul(poly[j], factor);
        }
        poly = next;
    }
    return poly;
}

function rsComputeEcc(data, eccLen) {
    const gen = rsGeneratorPoly(eccLen);
    const rem = new Uint8Array(eccLen);
    for (let i = 0; i < data.length; i++) {
        const factor = data[i] ^ rem[0];
        rem.copyWithin(0, 1);
        rem[eccLen - 1] = 0;
        if (factor !== 0) {
            for (let j = 0; j < eccLen; j++) {
                rem[j] ^= gfMul(gen[j + 1], factor);
            }
        }
    }
    return rem;
}

// Level M version table (v1..v10): [version, totalDataCodewords, eccPerBlock, blocksG1, dataG1, blocksG2, dataG2, alignCenters]
const VERSION_TABLE_M = [
    null,
    [1, 16, 10, 1, 16, 0, 0, []],
    [2, 28, 16, 1, 28, 0, 0, [6, 18]],
    [3, 44, 26, 1, 44, 0, 0, [6, 22]],
    [4, 64, 18, 2, 32, 0, 0, [6, 26]],
    [5, 86, 24, 2, 43, 0, 0, [6, 30]],
    [6, 108, 16, 4, 27, 0, 0, [6, 34]],
    [7, 124, 18, 4, 31, 0, 0, [6, 22, 38]],
    [8, 154, 22, 2, 38, 2, 39, [6, 24, 42]],
    [9, 182, 22, 3, 36, 2, 37, [6, 26, 46]],
    [10, 216, 26, 4, 43, 1, 44, [6, 28, 50]],
];

function chooseVersion(byteLen) {
    for (let v = 1; v <= 10; v++) {
        const totalData = VERSION_TABLE_M[v][1];
        const headerBits = 4 + (v <= 9 ? 8 : 16);
        const capBytes = Math.floor((totalData * 8 - headerBits) / 8);
        if (byteLen <= capBytes) return v;
    }
    throw new Error('QR payload exceeds supported Version 10-M capacity.');
}

function encodeDataCodewords(bytes, version) {
    const totalData = VERSION_TABLE_M[version][1];
    const bits = [];
    const pushBits = (val, len) => {
        for (let i = len - 1; i >= 0; i--) bits.push((val >>> i) & 1);
    };

    // Byte mode indicator (0100) + character count
    pushBits(0b0100, 4);
    pushBits(bytes.length, version <= 9 ? 8 : 16);
    for (const b of bytes) pushBits(b, 8);

    const maxBits = totalData * 8;
    const term = Math.min(4, maxBits - bits.length);
    pushBits(0, term);
    while (bits.length % 8 !== 0) bits.push(0);

    const codewords = new Uint8Array(totalData);
    let idx = 0;
    for (let i = 0; i < bits.length; i += 8) {
        let b = 0;
        for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
        codewords[idx++] = b;
    }
    const padBytes = [0xec, 0x11];
    let p = 0;
    while (idx < totalData) {
        codewords[idx++] = padBytes[p++ & 1];
    }
    return codewords;
}

function buildInterleavedStream(dataCodewords, version) {
    const [, , eccPerBlock, b1, d1, b2, d2] = VERSION_TABLE_M[version];
    const dataBlocks = [];
    const eccBlocks = [];
    let offset = 0;

    for (let i = 0; i < b1; i++) {
        const blk = dataCodewords.subarray(offset, offset + d1);
        offset += d1;
        dataBlocks.push(blk);
        eccBlocks.push(rsComputeEcc(blk, eccPerBlock));
    }
    for (let i = 0; i < b2; i++) {
        const blk = dataCodewords.subarray(offset, offset + d2);
        offset += d2;
        dataBlocks.push(blk);
        eccBlocks.push(rsComputeEcc(blk, eccPerBlock));
    }

    const out = [];
    const maxD = Math.max(d1, d2);
    for (let i = 0; i < maxD; i++) {
        for (const blk of dataBlocks) {
            if (i < blk.length) out.push(blk[i]);
        }
    }
    for (let i = 0; i < eccPerBlock; i++) {
        for (const ecc of eccBlocks) {
            out.push(ecc[i]);
        }
    }
    return new Uint8Array(out);
}

function formatBits(mask) {
    // ECC Level M = 00
    const data = (0b00 << 3) | (mask & 0b111);
    let rem = data << 10;
    for (let i = 14; i >= 10; i--) {
        if ((rem >>> i) & 1) rem ^= 0x537 << (i - 10);
    }
    return ((data << 10) | rem) ^ 0x5412;
}

function versionBits(version) {
    let rem = version << 12;
    for (let i = 17; i >= 12; i--) {
        if ((rem >>> i) & 1) rem ^= 0x1f25 << (i - 12);
    }
    return (version << 12) | rem;
}

/**
 * Generate a 2D boolean QR matrix (`true` = dark module).
 * @param {string} text
 * @returns {boolean[][]}
 */
export function generateQrMatrix(text) {
    const bytes = new TextEncoder().encode(text);
    const version = chooseVersion(bytes.length);
    const size = version * 4 + 17;

    const codewords = encodeDataCodewords(bytes, version);
    const stream = buildInterleavedStream(codewords, version);

    const grid = Array.from({ length: size }, () => new Int8Array(size).fill(-1));
    const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

    const setMod = (r, c, dark) => {
        if (r >= 0 && r < size && c >= 0 && c < size) {
            grid[r][c] = dark ? 1 : 0;
            isFunc[r][c] = 1;
        }
    };

    // Finder patterns + separators
    const drawFinder = (r0, c0) => {
        for (let dr = -1; dr <= 7; dr++) {
            for (let dc = -1; dc <= 7; dc++) {
                const r = r0 + dr;
                const c = c0 + dc;
                if (r < 0 || r >= size || c < 0 || c >= size) continue;
                const inOuter = dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6;
                const dark = inOuter && (
                    dr === 0 || dr === 6 || dc === 0 || dc === 6
                    || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
                );
                setMod(r, c, dark);
            }
        }
    };
    drawFinder(0, 0);
    drawFinder(0, size - 7);
    drawFinder(size - 7, 0);

    // Timing patterns
    for (let i = 8; i < size - 8; i++) {
        setMod(6, i, (i & 1) === 0);
        setMod(i, 6, (i & 1) === 0);
    }

    // Alignment patterns
    const centers = VERSION_TABLE_M[version][7];
    for (const r of centers) {
        for (const c of centers) {
            if (isFunc[r][c]) continue;
            for (let dr = -2; dr <= 2; dr++) {
                for (let dc = -2; dc <= 2; dc++) {
                    const dark = Math.max(Math.abs(dr), Math.abs(dc)) !== 1;
                    setMod(r + dr, c + dc, dark);
                }
            }
        }
    }

    // Reserve format info + dark module
    for (let i = 0; i <= 8; i++) {
        if (i !== 6) {
            setMod(8, i, false);
            setMod(i, 8, false);
        }
    }
    for (let i = 0; i < 8; i++) {
        setMod(8, size - 1 - i, false);
        setMod(size - 1 - i, 8, false);
    }
    setMod(size - 8, 8, true);

    // Version info for v >= 7
    if (version >= 7) {
        const vb = versionBits(version);
        for (let i = 0; i < 18; i++) {
            const bit = Boolean((vb >>> i) & 1);
            const r = Math.floor(i / 3);
            const c = size - 11 + (i % 3);
            setMod(r, c, bit);
            setMod(c, r, bit);
        }
    }

    // Place data bits in zig-zag columns
    let bitIdx = 0;
    const totalBits = stream.length * 8;
    for (let right = size - 1; right >= 1; right -= 2) {
        if (right === 6) right = 5;
        const upward = (((right + 1) & 2) === 0);
        for (let step = 0; step < size; step++) {
            const r = upward ? (size - 1 - step) : step;
            for (let dx = 0; dx < 2; dx++) {
                const c = right - dx;
                if (isFunc[r][c]) continue;
                let bit = 0;
                if (bitIdx < totalBits) {
                    bit = (stream[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
                    bitIdx++;
                }
                grid[r][c] = bit;
            }
        }
    }

    // Apply mask 0 ((r + c) % 2 === 0) — clean & standard; evaluate all 8 masks for best readability
    const maskFn = [
        (r, c) => (r + c) % 2 === 0,
        (r) => r % 2 === 0,
        (_r, c) => c % 3 === 0,
        (r, c) => (r + c) % 3 === 0,
        (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
        (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
        (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
        (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
    ];

    let bestMask = 0;
    let bestScore = Infinity;
    let bestMatrix = null;

    for (let m = 0; m < 8; m++) {
        const cand = grid.map((row, r) =>
            row.map((val, c) => (isFunc[r][c] ? val : (val ^ (maskFn[m](r, c) ? 1 : 0))))
        );

        // Write format info for this mask
        const fb = formatBits(m);
        for (let i = 0; i <= 5; i++) cand[8][i] = (fb >>> (14 - i)) & 1;
        cand[8][7] = (fb >>> 8) & 1;
        cand[8][8] = (fb >>> 7) & 1;
        cand[7][8] = (fb >>> 6) & 1;
        for (let i = 9; i < 15; i++) cand[14 - i][8] = (fb >>> (14 - i)) & 1;

        for (let i = 0; i < 8; i++) cand[size - 1 - i][8] = (fb >>> (14 - i)) & 1;
        for (let i = 8; i < 15; i++) cand[8][size - 15 + i] = (fb >>> (14 - i)) & 1;
        cand[size - 8][8] = 1;

        const score = penaltyScore(cand, size);
        if (score < bestScore) {
            bestScore = score;
            bestMask = m;
            bestMatrix = cand;
        }
    }

    void bestMask;
    return bestMatrix.map((row) => Array.from(row, (v) => v === 1));
}

function penaltyScore(mat, size) {
    let score = 0;
    // Rule 1: adjacent runs in rows & cols
    for (let r = 0; r < size; r++) {
        let runR = 1;
        let runC = 1;
        for (let i = 1; i < size; i++) {
            if (mat[r][i] === mat[r][i - 1]) runR++;
            else {
                if (runR >= 5) score += 3 + (runR - 5);
                runR = 1;
            }
            if (mat[i][r] === mat[i - 1][r]) runC++;
            else {
                if (runC >= 5) score += 3 + (runC - 5);
                runC = 1;
            }
        }
        if (runR >= 5) score += 3 + (runR - 5);
        if (runC >= 5) score += 3 + (runC - 5);
    }
    // Rule 2: 2x2 blocks
    for (let r = 0; r < size - 1; r++) {
        for (let c = 0; c < size - 1; c++) {
            const v = mat[r][c];
            if (v === mat[r][c + 1] && v === mat[r + 1][c] && v === mat[r + 1][c + 1]) {
                score += 3;
            }
        }
    }
    return score;
}

/**
 * Render an inline SVG QR code string (white quiet-zone + dark crisp modules).
 * @param {string} text
 * @param {number} [pxSize=220]
 * @returns {string}
 */
export function renderQrSvg(text, pxSize = 220) {
    const matrix = generateQrMatrix(text);
    const n = matrix.length;
    const quiet = 4;
    const total = n + quiet * 2;

    const rects = [];
    for (let r = 0; r < n; r++) {
        for (let c = 0; c < n; c++) {
            if (matrix[r][c]) {
                rects.push(`M${c + quiet},${r + quiet}h1v1h-1z`);
            }
        }
    }

    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${total} ${total}" width="${pxSize}" height="${pxSize}" shape-rendering="crispEdges" role="img" aria-label="2FA QR Code"><rect width="${total}" height="${total}" fill="#ffffff" rx="2"/><path d="${rects.join('')}" fill="#0f172a"/></svg>`;
}
