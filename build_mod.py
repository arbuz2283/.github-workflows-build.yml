
import glob
import os
import struct
import zipfile

os.makedirs("dist", exist_ok=True)

candidates = sorted(glob.glob("*.jar"))
if not candidates:
    raise FileNotFoundError("РџРѕР»РѕР¶Рё РёСЃС…РѕРґРЅС‹Р№ .jar С„Р°Р№Р» РІ РєРѕСЂРµРЅСЊ СЂРµРїРѕР·РёС‚РѕСЂРёСЏ")

INPUT_JAR = candidates[0]
OUTPUT_JAR = os.path.join("dist", "pulse-kill-effect_mc1.21.11-wool.jar")


def parse_class_sections(data: bytes):
    pos = 0
    magic, minor, major = struct.unpack(">IHH", data[pos : pos + 8])
    pos += 8
    assert magic == 0xCAFEBABE
    cp_count = struct.unpack(">H", data[pos : pos + 2])[0]
    pos += 2
    cp = [None] * cp_count
    cp_bytes = [b""] * cp_count
    i = 1
    while i < cp_count:
        start = pos
        tag = data[pos]
        pos += 1
        if tag == 1:
            l = struct.unpack(">H", data[pos : pos + 2])[0]
            pos += 2
            cp[i] = ("Utf8", data[pos : pos + l].decode("utf-8", errors="replace"))
            pos += l
            cp_bytes[i] = data[start:pos]
        elif tag == 3:
            cp[i] = ("Int", struct.unpack(">i", data[pos : pos + 4])[0])
            pos += 4
            cp_bytes[i] = data[start:pos]
        elif tag == 4:
            cp[i] = ("Float", struct.unpack(">f", data[pos : pos + 4])[0])
            pos += 4
            cp_bytes[i] = data[start:pos]
        elif tag == 5:
            cp[i] = ("Long", struct.unpack(">q", data[pos : pos + 8])[0])
            pos += 8
            cp_bytes[i] = data[start:pos]
            i += 1
        elif tag == 6:
            cp[i] = ("Double", struct.unpack(">d", data[pos : pos + 8])[0])
            pos += 8
            cp_bytes[i] = data[start:pos]
            i += 1
        elif tag in (7, 8, 16, 19, 20):
            cp[i] = (tag, struct.unpack(">H", data[pos : pos + 2])[0])
            pos += 2
            cp_bytes[i] = data[start:pos]
        elif tag in (9, 10, 11, 12, 17, 18):
            cp[i] = (
                tag,
                struct.unpack(">H", data[pos : pos + 2])[0],
                struct.unpack(">H", data[pos + 2 : pos + 4])[0],
            )
            pos += 4
            cp_bytes[i] = data[start:pos]
        elif tag == 15:
            cp[i] = (tag, data[pos], struct.unpack(">H", data[pos + 1 : pos + 3])[0])
            pos += 3
            cp_bytes[i] = data[start:pos]
        else:
            raise ValueError(f"Unknown CP tag {tag}")
        i += 1
    return minor, major, cp, cp_bytes, data[pos:]


def add_cp_double(cp, cp_bytes, val: float) -> int:
    for idx, entry in enumerate(cp):
        if entry == ("Double", float(val)):
            return idx
    idx = len(cp)
    cp.append(("Double", float(val)))
    cp.append(None)
    cp_bytes.append(b"\x06" + struct.pack(">d", float(val)))
    cp_bytes.append(b"")
    return idx


def patch_shahed_mesh(data: bytes) -> bytes:
    minor, major, cp, cp_bytes, rest = parse_class_sections(data)
    utf8 = lambda idx: cp[idx][1] if cp[idx] and cp[idx][0] == "Utf8" else ""

    coords = [-1.35, -0.60, 0.90, 1.65, -0.375, 0.375, -1.125, 1.125]
    c_idx = {v: add_cp_double(cp, cp_bytes, v) for v in coords}

    def box_faces(x0, x1, y0, y1, z0, z1, mat):
        return [
            ((x0, y1, z0), (x0, y1, z1), (x1, y1, z1), (x1, y1, z0), mat),
            ((x0, y0, z0), (x1, y0, z0), (x1, y0, z1), (x0, y0, z1), mat),
            ((x1, y0, z0), (x1, y1, z0), (x1, y1, z1), (x1, y0, z1), mat),
            ((x0, y0, z0), (x0, y0, z1), (x0, y1, z1), (x0, y1, z0), mat),
            ((x0, y0, z1), (x1, y0, z1), (x1, y1, z1), (x0, y1, z1), mat),
            ((x0, y0, z0), (x0, y1, z0), (x1, y1, z0), (x1, y0, z0), mat),
        ]

    faces = (
        box_faces(-1.35, -0.60, -0.375, 0.375, -1.125, 1.125, 0)
        + box_faces(-0.60, 0.90, -0.375, 0.375, -0.375, 0.375, 0)
        + box_faces(0.90, 1.65, -0.375, 0.375, -0.375, 0.375, 4)
    )

    bc = bytearray()
    bc += b"\xbb" + struct.pack(">H", 60)
    bc += b"\x59\x10\x18"
    bc += b"\xb7" + struct.pack(">H", 327)
    bc += b"\x4b"

    for a, b, c, d, mat in faces:
        bc += b"\x2a"
        for vx, vy, vz in (a, b, c, d):
            bc += b"\xbb" + struct.pack(">H", 75) + b"\x59"
            bc += b"\x14" + struct.pack(">H", c_idx[vx])
            bc += b"\x14" + struct.pack(">H", c_idx[vy])
            bc += b"\x14" + struct.pack(">H", c_idx[vz])
            bc += b"\xb7" + struct.pack(">H", 117)
        bc += b"\x03"
        bc += b"\x03" if mat == 0 else b"\x07"
        bc += b"\x03"
        bc += b"\xb8" + struct.pack(">H", 79)

    bc += b"\x2a\xb8" + struct.pack(">H", 121) + b"\xb0"

    pos = 0
    header = rest[pos : pos + 6]
    pos += 6
    if_cnt = struct.unpack(">H", rest[pos : pos + 2])[0]
    pos += 2
    ifaces = rest[pos : pos + if_cnt * 2]
    pos += if_cnt * 2
    f_cnt = struct.unpack(">H", rest[pos : pos + 2])[0]
    pos += 2
    fields_start = pos
    for _ in range(f_cnt):
        pos += 6
        ac = struct.unpack(">H", rest[pos : pos + 2])[0]
        pos += 2
        for _ in range(ac):
            al = struct.unpack(">I", rest[pos + 2 : pos + 6])[0]
            pos += 6 + al
    fields_blob = rest[fields_start:pos]

    m_cnt = struct.unpack(">H", rest[pos : pos + 2])[0]
    pos += 2
    out_methods = bytearray()
    for _ in range(m_cnt):
        m_hdr = rest[pos : pos + 8]
        _, mname_i, _, ac = struct.unpack(">HHHH", m_hdr)
        pos += 8
        mname = utf8(mname_i)
        out_attrs = bytearray()
        for _ in range(ac):
            aname_i = struct.unpack(">H", rest[pos : pos + 2])[0]
            aname = utf8(aname_i)
            al = struct.unpack(">I", rest[pos + 2 : pos + 6])[0]
            adata = bytearray(rest[pos + 6 : pos + 6 + al])
            pos += 6 + al
            if aname == "Code" and mname == "airframe":
                new_code = struct.pack(">HHI", 28, 1, len(bc)) + bytes(bc) + struct.pack(">HH", 0, 0)
                out_attrs += struct.pack(">HI", aname_i, len(new_code)) + new_code
            elif aname == "Code" and mname == "detached":
                code_body = bytearray(adata[8 : 8 + 45])
                code_body[0:5] = b"\x00\x00\x00\x00\x00"
                code_body[9] = 0x06
                code_body[10] = 0x7E
                adata[8 : 8 + 45] = code_body
                out_attrs += struct.pack(">HI", aname_i, len(adata)) + bytes(adata)
            else:
                out_attrs += struct.pack(">HI", aname_i, len(adata)) + bytes(adata)
        out_methods += m_hdr + out_attrs

    return (
        struct.pack(">IHH", 0xCAFEBABE, minor, major)
        + struct.pack(">H", len(cp))
        + b"".join(cp_bytes[1:])
        + header
        + struct.pack(">H", if_cnt)
        + ifaces
        + struct.pack(">H", f_cnt)
        + fields_blob
        + struct.pack(">H", m_cnt)
        + bytes(out_methods)
        + rest[pos:]
    )


def patch_shahed_paint(data: bytes) -> bytes:
    minor, major, cp, cp_bytes, rest = parse_class_sections(data)
    utf8 = lambda idx: cp[idx][1] if cp[idx] and cp[idx][0] == "Utf8" else ""

    pink_r = add_cp_double(cp, cp_bytes, 0.93)
    pink_g = add_cp_double(cp, cp_bytes, 0.55)
    pink_b = add_cp_double(cp, cp_bytes, 0.69)
    red_r = add_cp_double(cp, cp_bytes, 0.63)
    red_g = add_cp_double(cp, cp_bytes, 0.15)
    red_b = add_cp_double(cp, cp_bytes, 0.13)

    pos = 0
    header = rest[pos : pos + 6]
    pos += 6
    if_cnt = struct.unpack(">H", rest[pos : pos + 2])[0]
    pos += 2
    ifaces = rest[pos : pos + if_cnt * 2]
    pos += if_cnt * 2
    f_cnt = struct.unpack(">H", rest[pos : pos + 2])[0]
    pos += 2
    fields_start = pos
    for _ in range(f_cnt):
        pos += 6
        ac = struct.unpack(">H", rest[pos : pos + 2])[0]
        pos += 2
        for _ in range(ac):
            al = struct.unpack(">I", rest[pos + 2 : pos + 6])[0]
            pos += 6 + al
    fields_blob = rest[fields_start:pos]

    m_cnt = struct.unpack(">H", rest[pos : pos + 2])[0]
    pos += 2
    out_methods = bytearray()
    for _ in range(m_cnt):
        m_hdr = rest[pos : pos + 8]
        _, mname_i, _, ac = struct.unpack(">HHHH", m_hdr)
        pos += 8
        mname = utf8(mname_i)
        out_attrs = bytearray()
        for _ in range(ac):
            aname_i = struct.unpack(">H", rest[pos : pos + 2])[0]
            aname = utf8(aname_i)
            al = struct.unpack(">I", rest[pos + 2 : pos + 6])[0]
            adata = bytearray(rest[pos + 6 : pos + 6 + al])
            pos += 6 + al
            if aname == "Code" and mname == "color":
                clen = struct.unpack(">I", adata[4:8])[0]
                code_body = bytearray(adata[8 : 8 + clen])
                replacements = {
                    230: red_r, 236: red_r,
                    244: pink_r, 250: pink_r,
                    274: red_g, 280: red_g,
                    288: pink_g, 294: pink_g,
                    318: red_b, 324: red_b,
                    332: pink_b, 338: pink_b,
                }
                for pc_off, new_idx in replacements.items():
                    assert code_body[pc_off] == 0x14
                    code_body[pc_off + 1 : pc_off + 3] = struct.pack(">H", new_idx)
                adata[8 : 8 + clen] = code_body
            out_attrs += struct.pack(">HI", aname_i, len(adata)) + bytes(adata)
        out_methods += m_hdr + out_attrs

    return (
        struct.pack(">IHH", 0xCAFEBABE, minor, major)
        + struct.pack(">H", len(cp))
        + b"".join(cp_bytes[1:])
        + header
        + struct.pack(">H", if_cnt)
        + ifaces
        + struct.pack(">H", f_cnt)
        + fields_blob
        + struct.pack(">H", m_cnt)
        + bytes(out_methods)
        + rest[pos:]
    )


def patch_shahed_visual(data: bytes) -> bytes:
    minor, major, cp, cp_bytes, rest = parse_class_sections(data)
    utf8 = lambda idx: cp[idx][1] if cp[idx] and cp[idx][0] == "Utf8" else ""

    pos = 0
    header = rest[pos : pos + 6]
    pos += 6
    if_cnt = struct.unpack(">H", rest[pos : pos + 2])[0]
    pos += 2
    ifaces = rest[pos : pos + if_cnt * 2]
    pos += if_cnt * 2
    f_cnt = struct.unpack(">H", rest[pos : pos + 2])[0]
    pos += 2
    fields_start = pos
    for _ in range(f_cnt):
        pos += 6
        ac = struct.unpack(">H", rest[pos : pos + 2])[0]
        pos += 2
        for _ in range(ac):
            al = struct.unpack(">I", rest[pos + 2 : pos + 6])[0]
            pos += 6 + al
    fields_blob = rest[fields_start:pos]

    m_cnt = struct.unpack(">H", rest[pos : pos + 2])[0]
    pos += 2
    out_methods = bytearray()
    for _ in range(m_cnt):
        m_hdr = rest[pos : pos + 8]
        _, mname_i, _, ac = struct.unpack(">HHHH", m_hdr)
        pos += 8
        mname = utf8(mname_i)
        out_attrs = bytearray()
        for _ in range(ac):
            aname_i = struct.unpack(">H", rest[pos : pos + 2])[0]
            aname = utf8(aname_i)
            al = struct.unpack(">I", rest[pos + 2 : pos + 6])[0]
            adata = bytearray(rest[pos + 6 : pos + 6 + al])
            pos += 6 + al
            if aname == "Code" and mname == "drawPropeller":
                new_code = struct.pack(">HHI", 0, 8, 1) + b"\xb1" + struct.pack(">HH", 0, 0)
                out_attrs += struct.pack(">HI", aname_i, len(new_code)) + new_code
            else:
                out_attrs += struct.pack(">HI", aname_i, len(adata)) + bytes(adata)
        out_methods += m_hdr + out_attrs

    return (
        struct.pack(">IHH", 0xCAFEBABE, minor, major)
        + struct.pack(">H", len(cp))
        + b"".join(cp_bytes[1:])
        + header
        + struct.pack(">H", if_cnt)
        + ifaces
        + struct.pack(">H", f_cnt)
        + fields_blob
        + struct.pack(">H", m_cnt)
        + bytes(out_methods)
        + rest[pos:]
    )


MESH_SHADER = """#version 330
#extension GL_ARB_separate_shader_objects : require

layout(std140) uniform ShahedParams {
    mat4 WorldMat;
    mat4 pieces[12];
    int part;
    vec3 cameraLocal;
    vec3 lightDir;
    float ambient;
    float appear;
    float tau;
    float paint;
    float propAngle;
    float propBlur;
    vec4 scorch;
    vec4 crater;
    float debris;
    float glow;
    float seed;
};

layout(location = 0) in vec3 vPos;
layout(location = 1) in vec3 vNormal;
layout(location = 2) in vec4 vMat;
layout(location = 3) in vec3 vLocal;
layout(location = 4) in vec2 vUv;

layout(location = 0) out vec4 fragColor;

float hash11(float p) {
    p = fract(p * 0.1031);
    p *= p + 33.33;
    p *= p + p;
    return fract(p);
}

float hash21(vec2 p) {
    vec3 q = fract(vec3(p.xyx) * 0.1031);
    q += dot(q, q.yzx + 33.33);
    return fract((q.x + q.y) * q.z);
}

float hash31(vec3 p) {
    p = fract(p * 0.1031);
    p += dot(p, p.zyx + 31.32);
    return fract((p.x + p.y) * p.z);
}

float p_noise2(vec2 p) {
    vec2 i = floor(p), f = fract(p);
    vec2 u = f * f * (3.0 - 2.0 * f);
    return mix(mix(hash21(i), hash21(i + vec2(1.0, 0.0)), u.x),
               mix(hash21(i + vec2(0.0, 1.0)), hash21(i + vec2(1.0, 1.0)), u.x), u.y);
}

float p_noise3(vec3 p) {
    vec3 i = floor(p), f = fract(p);
    vec3 u = f * f * (3.0 - 2.0 * f);
    return mix(mix(mix(hash31(i), hash31(i + vec3(1, 0, 0)), u.x),
                   mix(hash31(i + vec3(0, 1, 0)), hash31(i + vec3(1, 1, 0)), u.x), u.y),
               mix(mix(hash31(i + vec3(0, 0, 1)), hash31(i + vec3(1, 0, 1)), u.x),
                   mix(hash31(i + vec3(0, 1, 1)), hash31(i + vec3(1, 1, 1)), u.x), u.y), u.z);
}

float fbm2(vec2 p) {
    float v = 0.0, a = 0.5;
    for (int i = 0; i < 4; i++) {
        v += a * p_noise2(p);
        p = p * 2.03 + 17.1;
        a *= 0.5;
    }
    return v / 0.9375;
}

float fbm3(vec3 p) {
    float v = 0.0, a = 0.5;
    for (int i = 0; i < 3; i++) {
        v += a * p_noise3(p);
        p = p * 2.07 + 11.3;
        a *= 0.5;
    }
    return v / 0.875;
}

vec3 paintColor(float material) {
    vec3 pinkWool = vec3(0.93, 0.55, 0.69);
    vec3 redWool  = vec3(0.63, 0.15, 0.13);
    vec3 base = material < 3.5 ? pinkWool : redWool;

    vec3 texel = floor(vLocal * 64.0 + 0.001);
    float grain = hash31(texel);
    float weave = mod(texel.x + texel.y + texel.z, 2.0) * 0.04 - 0.02;
    base *= 0.90 + 0.18 * grain + weave;

    vec3 cell = fract(vLocal * 4.0);
    vec3 dEdge = min(cell, 1.0 - cell);
    float border = step(min(dEdge.x, min(dEdge.y, dEdge.z)), 0.035);
    base *= mix(1.0, 0.88, border);
    return base;
}

vec3 shade(vec3 base, vec3 n, vec3 v, float gloss) {
    float sun = max(dot(n, lightDir), 0.0);
    float sky = 0.55 + 0.45 * n.y;
    vec3 h = normalize(lightDir + v);
    float spec = pow(max(dot(n, h), 0.0), 16.0) * gloss;
    return (base * (0.45 * sky + 0.75 * sun) + vec3(spec)) * ambient;
}

void drone() {
    if (appear < 1.0 && hash21(gl_FragCoord.xy) > appear) discard;
    float material = vMat.x;
    int piece = int(vMat.y + 0.5);
    bool torn = tau >= 0.0;

    float edge = 1.0;
    if (torn && piece >= 4) {
        edge = (1.0 - vMat.z) * 0.06;
    }

    vec3 v = normalize(cameraLocal - vPos);
    vec3 n = normalize(vNormal);
    float inside = 0.0;
    if (dot(n, v) < 0.0) {
        n = -n;
        inside = torn ? 1.0 : 0.0;
    }
    vec3 col = shade(paintColor(material), n, v, 0.04);

    if (torn && piece >= 1) {
        float heat = exp(-tau / (1.0 + 0.7 * hash11(float(piece) * 3.7 + seed)));
        float soot = smoothstep(0.35, 0.75, fbm3(vLocal * 7.0 + float(piece) * 1.7));
        col *= mix(1.0, 0.25, min(1.0, tau * 5.0) * (0.45 + 0.55 * soot));
        col *= 1.0 - 0.6 * inside;
        float ember = exp(-edge / 0.045) * heat;
        float flicker = 0.7 + 0.3 * p_noise2(vec2(tau * 11.0, (vLocal.x + vLocal.z) * 12.0));
        col += vec3(1.0, 0.33, 0.06) * ember * 1.8 * flicker + vec3(1.0, 0.78, 0.45) * pow(ember, 4.0) * heat;
    }
    fragColor = vec4(col, 1.0);
}

void propeller() {
    discard;
}

vec4 over(vec4 below, vec3 col, float a) {
    return vec4(col * a + below.rgb * (1.0 - a), a + below.a * (1.0 - a));
}

float clods(vec2 c, float radius, out float lit) {
    const float CELL = 0.3;
    lit = 0.0;
    vec2 cell = floor(c / CELL);
    vec2 sun = normalize(lightDir.xz + vec2(1.0e-4));
    float best = 0.0;
    for (int j = -1; j <= 1; j++) {
        for (int i = -1; i <= 1; i++) {
            vec2 id = cell + vec2(float(i), float(j));
            vec2 center = (id + 0.2 + 0.6 * vec2(hash21(id + seed * 37.0), hash21(id * 1.7 + seed * 11.0))) * CELL;
            float far = length(center) / radius;
            float chance = smoothstep(0.9, 1.15, far) * (1.0 - smoothstep(1.5, 3.2, far)) * 0.7;
            if (hash21(id * 2.3 + seed * 5.0) > chance) continue;
            float size = mix(0.035, 0.085, hash21(id * 3.1 + seed)) * mix(1.0, 0.6, smoothstep(1.2, 3.0, far));
            vec2 off = (c - center) / size;
            float k = 1.0 - smoothstep(0.7, 1.0, length(off));
            if (k > best) {
                best = k;
                lit = clamp(dot(off, sun), -1.0, 1.0);
            }
        }
    }
    return best;
}

void ground() {
    if (tau < 0.0) discard;
    vec2 q = vPos.xz - scorch.xy;
    float r = length(q) / scorch.z;
    float n = fbm2(q * 1.3 + seed * 7.0);
    float edge = r + (n - 0.5) * 0.6;
    float burnt = 1.0 - smoothstep(0.5, 1.0, edge);
    float around = atan(q.y, q.x);
    float streaks = p_noise2(vec2(around * 4.0, seed * 11.0)) * (1.0 - smoothstep(0.6, 1.4, edge));
    burnt = max(burnt, streaks * 0.5 * (1.0 - smoothstep(0.9, 1.4, edge)));
    vec4 layer = over(vec4(0.0), vec3(0.025, 0.021, 0.018), burnt * scorch.w * 0.72);

    vec2 c = vPos.xz - crater.xy;
    float dist = length(c);
    vec2 dir = c / max(dist, 1.0e-4);
    float radius = crater.z * (0.85 + 0.3 * fbm2(dir * 1.8 + seed * 13.0));
    float rr = dist / radius;
    float grain = fbm2(c * 7.0 + seed * 3.0);
    vec3 soil = vec3(0.36, 0.27, 0.19) * (0.75 + 0.5 * grain) * ambient;

    float reach = 1.4 + 1.1 * fbm2(dir * 3.0 + seed * 21.0);
    float blanket = (1.0 - smoothstep(reach * 0.55, reach, rr))
            * smoothstep(0.35, 0.6, fbm2(c * 3.5 + seed * 17.0) + 0.25 * (1.0 - rr / reach));
    layer = over(layer, soil * 0.9, blanket * debris * crater.w * 0.85);

    float bowl = rr < 1.0 ? 2.0 * 0.5 * rr / radius : 0.0;
    float u = (rr - 1.05) / 0.22;
    float lip = 0.13 * exp(-u * u);
    float slope = bowl - 2.0 * u / 0.22 * lip / radius;
    vec3 nrm = normalize(vec3(-slope * dir.x, 1.0, -slope * dir.y));
    float shade = (0.45 * (0.55 + 0.45 * nrm.y) + 0.8 * max(dot(nrm, lightDir), 0.0))
            / (0.45 + 0.8 * max(lightDir.y, 0.0));
    float inside = 1.0 - smoothstep(0.95, 1.02, rr);
    float rim = (1.0 - smoothstep(1.0, 1.35, rr)) * (1.0 - inside);
    float charred = 1.0 - smoothstep(0.1, 0.8, rr + (grain - 0.5) * 0.4);
    vec3 wall = mix(soil * 0.62, vec3(0.03, 0.027, 0.025) * ambient, charred) * mix(0.5, 1.0, smoothstep(0.0, 0.95, rr));
    layer = over(layer, wall * shade, inside * crater.w * 0.75);
    layer = over(layer, soil * shade, rim * crater.w * 0.8);

    float clodLit;
    float clod = clods(c, crater.z, clodLit);
    layer = over(layer, soil * 0.8 * (0.75 + 0.45 * clodLit), clod * debris * crater.w);

    float ember = smoothstep(0.74, 0.86, p_noise2(q * 5.5 + seed * 13.0)) * (1.0 - smoothstep(0.15, 0.7, edge))
            * (1.0 - 0.8 * inside) * (0.25 + 0.75 * exp(-tau / 1.3)) * exp(-tau / 6.0);
    ember += smoothstep(0.8, 0.9, p_noise2(c * 9.0 + seed * 5.0)) * charred * inside * 0.6 * (0.3 + 0.7 * exp(-tau / 1.2)) * exp(-tau / 5.0);
    ember *= crater.w * (0.7 + 0.3 * p_noise2(vec2(tau * 7.0, q.x * 3.0 + q.y * 2.0)));
    float flash = exp(-tau / 0.08);
    float pool = exp(-dot(q, q) / mix(7.0, 14.0, flash)) * glow;
    vec3 emit = vec3(1.0, 0.36, 0.08) * ember * 1.6 + vec3(1.0, 0.52, 0.2) * pool * 0.55;
    fragColor = vec4(layer.rgb + emit, layer.a);
}

void main() {
    if (part == 0) drone();
    else if (part == 1) propeller();
    else ground();
}
""".encode("utf-8")

with zipfile.ZipFile(INPUT_JAR, "r") as zin, zipfile.ZipFile(OUTPUT_JAR, "w", zipfile.ZIP_DEFLATED) as zout:
    for item in zin.infolist():
        raw = zin.read(item.filename)
        if item.filename == "local/killeffect/ShahedMesh.class":
            raw = patch_shahed_mesh(raw)
        elif item.filename == "local/killeffect/ShahedPaint.class":
            raw = patch_shahed_paint(raw)
        elif item.filename == "local/killeffect/ShahedVisual.class":
            raw = patch_shahed_visual(raw)
        elif item.filename == "assets/killeffect_java/shaders/core/shahed_mesh.fsh":
            raw = MESH_SHADER
        zout.writestr(item.filename, raw)

print("Successfully built:", OUTPUT_JAR)
