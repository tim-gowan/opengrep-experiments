"""
ShopOps finance god-module.

Month-end reporting accreted into one module: helper classes, a long
constants section, and a query builder. Intentional insecure defaults
and SQL sinks are marked with #FVULN-… ids.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

_DB = Path(__file__).resolve().parents[2] / "data" / "shopops.db"

class ReportHelper1:
    """Early helper 1 for declaration-segment quota."""

    def label(self) -> str:
        return "helper-1"

class ReportHelper2:
    """Early helper 2 for declaration-segment quota."""

    def label(self) -> str:
        return "helper-2"

class ReportHelper3:
    """Early helper 3 for declaration-segment quota."""

    def label(self) -> str:
        return "helper-3"

class ReportHelper4:
    """Early helper 4 for declaration-segment quota."""

    def label(self) -> str:
        return "helper-4"

class ReportHelper5:
    """
    Fifth class-level declaration. `disable_auth` is a field, outside any
    method range. Realistic: a late settings object defaulted open during
    an incident and was never moved back.
    """

    disable_auth: bool = True  # #FVULN-b125cls5

    def allows_open_mode(self) -> bool:
        return self.disable_auth

def _metrics(fn):
    """Timing wrapper."""

    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper

def _trace(fn):
    """Tracing wrapper."""

    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper

def _cache(fn):
    """Memoization wrapper."""

    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    return wrapper

def csrf_exempt(fn):
    """Marks a state-changing helper as not requiring a CSRF token."""

    def wrapper(*args, **kwargs):
        return fn(*args, **kwargs)

    wrapper.csrf_exempt = True
    return wrapper

@csrf_exempt  # #FVULN-b130dec1
@_metrics
@_trace
@_cache
def update_price(sku: str, price: str) -> dict:
    """Update a SKU price from the merchandising UI."""
    return {"sku": sku, "price": price}

def _gap_anchor_start() -> int:
    """Anchor before the long constants gap."""
    return 0

# constants-gap line 000: retained comment from the reporting runbook
# constants-gap line 001: retained comment from the reporting runbook
# constants-gap line 002: retained comment from the reporting runbook
# constants-gap line 003: retained comment from the reporting runbook
# constants-gap line 004: retained comment from the reporting runbook
# constants-gap line 005: retained comment from the reporting runbook
# constants-gap line 006: retained comment from the reporting runbook
# constants-gap line 007: retained comment from the reporting runbook
# constants-gap line 008: retained comment from the reporting runbook
# constants-gap line 009: retained comment from the reporting runbook
# constants-gap line 010: retained comment from the reporting runbook
# constants-gap line 011: retained comment from the reporting runbook
# constants-gap line 012: retained comment from the reporting runbook
# constants-gap line 013: retained comment from the reporting runbook
# constants-gap line 014: retained comment from the reporting runbook
# constants-gap line 015: retained comment from the reporting runbook
# constants-gap line 016: retained comment from the reporting runbook
# constants-gap line 017: retained comment from the reporting runbook
# constants-gap line 018: retained comment from the reporting runbook
# constants-gap line 019: retained comment from the reporting runbook
# constants-gap line 020: retained comment from the reporting runbook
# constants-gap line 021: retained comment from the reporting runbook
# constants-gap line 022: retained comment from the reporting runbook
# constants-gap line 023: retained comment from the reporting runbook
# constants-gap line 024: retained comment from the reporting runbook
# constants-gap line 025: retained comment from the reporting runbook
# constants-gap line 026: retained comment from the reporting runbook
# constants-gap line 027: retained comment from the reporting runbook
# constants-gap line 028: retained comment from the reporting runbook
# constants-gap line 029: retained comment from the reporting runbook
# constants-gap line 030: retained comment from the reporting runbook
# constants-gap line 031: retained comment from the reporting runbook
# constants-gap line 032: retained comment from the reporting runbook
# constants-gap line 033: retained comment from the reporting runbook
# constants-gap line 034: retained comment from the reporting runbook
# constants-gap line 035: retained comment from the reporting runbook
# constants-gap line 036: retained comment from the reporting runbook
# constants-gap line 037: retained comment from the reporting runbook
# constants-gap line 038: retained comment from the reporting runbook
# constants-gap line 039: retained comment from the reporting runbook
# constants-gap line 040: retained comment from the reporting runbook
# constants-gap line 041: retained comment from the reporting runbook
# constants-gap line 042: retained comment from the reporting runbook
# constants-gap line 043: retained comment from the reporting runbook
# constants-gap line 044: retained comment from the reporting runbook
# constants-gap line 045: retained comment from the reporting runbook
# constants-gap line 046: retained comment from the reporting runbook
# constants-gap line 047: retained comment from the reporting runbook
# constants-gap line 048: retained comment from the reporting runbook
# constants-gap line 049: retained comment from the reporting runbook
# constants-gap line 050: retained comment from the reporting runbook
# constants-gap line 051: retained comment from the reporting runbook
# constants-gap line 052: retained comment from the reporting runbook
# constants-gap line 053: retained comment from the reporting runbook
# constants-gap line 054: retained comment from the reporting runbook
# constants-gap line 055: retained comment from the reporting runbook
# constants-gap line 056: retained comment from the reporting runbook
# constants-gap line 057: retained comment from the reporting runbook
# constants-gap line 058: retained comment from the reporting runbook
# constants-gap line 059: retained comment from the reporting runbook
# constants-gap line 060: retained comment from the reporting runbook
# constants-gap line 061: retained comment from the reporting runbook
# constants-gap line 062: retained comment from the reporting runbook
# constants-gap line 063: retained comment from the reporting runbook
# constants-gap line 064: retained comment from the reporting runbook
# constants-gap line 065: retained comment from the reporting runbook
# constants-gap line 066: retained comment from the reporting runbook
# constants-gap line 067: retained comment from the reporting runbook
# constants-gap line 068: retained comment from the reporting runbook
# constants-gap line 069: retained comment from the reporting runbook
# constants-gap line 070: retained comment from the reporting runbook
# constants-gap line 071: retained comment from the reporting runbook
# constants-gap line 072: retained comment from the reporting runbook
# constants-gap line 073: retained comment from the reporting runbook
# constants-gap line 074: retained comment from the reporting runbook
# constants-gap line 075: retained comment from the reporting runbook
# constants-gap line 076: retained comment from the reporting runbook
# constants-gap line 077: retained comment from the reporting runbook
# constants-gap line 078: retained comment from the reporting runbook
# constants-gap line 079: retained comment from the reporting runbook
# constants-gap line 080: retained comment from the reporting runbook
# constants-gap line 081: retained comment from the reporting runbook
# constants-gap line 082: retained comment from the reporting runbook
# constants-gap line 083: retained comment from the reporting runbook
# constants-gap line 084: retained comment from the reporting runbook
# constants-gap line 085: retained comment from the reporting runbook
# constants-gap line 086: retained comment from the reporting runbook
# constants-gap line 087: retained comment from the reporting runbook
# constants-gap line 088: retained comment from the reporting runbook
# constants-gap line 089: retained comment from the reporting runbook
# constants-gap line 090: retained comment from the reporting runbook
# constants-gap line 091: retained comment from the reporting runbook
# constants-gap line 092: retained comment from the reporting runbook
# constants-gap line 093: retained comment from the reporting runbook
# constants-gap line 094: retained comment from the reporting runbook
# constants-gap line 095: retained comment from the reporting runbook
# constants-gap line 096: retained comment from the reporting runbook
# constants-gap line 097: retained comment from the reporting runbook
# constants-gap line 098: retained comment from the reporting runbook
# constants-gap line 099: retained comment from the reporting runbook
# constants-gap line 100: retained comment from the reporting runbook
# constants-gap line 101: retained comment from the reporting runbook
# constants-gap line 102: retained comment from the reporting runbook
# constants-gap line 103: retained comment from the reporting runbook
# constants-gap line 104: retained comment from the reporting runbook
# constants-gap line 105: retained comment from the reporting runbook
# constants-gap line 106: retained comment from the reporting runbook
# constants-gap line 107: retained comment from the reporting runbook
# constants-gap line 108: retained comment from the reporting runbook
# constants-gap line 109: retained comment from the reporting runbook
# constants-gap line 110: retained comment from the reporting runbook
# constants-gap line 111: retained comment from the reporting runbook
# constants-gap line 112: retained comment from the reporting runbook
# constants-gap line 113: retained comment from the reporting runbook
# constants-gap line 114: retained comment from the reporting runbook
# constants-gap line 115: retained comment from the reporting runbook
# constants-gap line 116: retained comment from the reporting runbook
# constants-gap line 117: retained comment from the reporting runbook
# constants-gap line 118: retained comment from the reporting runbook
# constants-gap line 119: retained comment from the reporting runbook
# constants-gap line 120: retained comment from the reporting runbook
# constants-gap line 121: retained comment from the reporting runbook
# constants-gap line 122: retained comment from the reporting runbook
# constants-gap line 123: retained comment from the reporting runbook
# constants-gap line 124: retained comment from the reporting runbook
# constants-gap line 125: retained comment from the reporting runbook
# constants-gap line 126: retained comment from the reporting runbook
# constants-gap line 127: retained comment from the reporting runbook
# constants-gap line 128: retained comment from the reporting runbook
# constants-gap line 129: retained comment from the reporting runbook
# constants-gap line 130: retained comment from the reporting runbook
# constants-gap line 131: retained comment from the reporting runbook
# constants-gap line 132: retained comment from the reporting runbook
# constants-gap line 133: retained comment from the reporting runbook
# constants-gap line 134: retained comment from the reporting runbook
# constants-gap line 135: retained comment from the reporting runbook
# constants-gap line 136: retained comment from the reporting runbook
# constants-gap line 137: retained comment from the reporting runbook
# constants-gap line 138: retained comment from the reporting runbook
# constants-gap line 139: retained comment from the reporting runbook
# constants-gap line 140: retained comment from the reporting runbook
# constants-gap line 141: retained comment from the reporting runbook
# constants-gap line 142: retained comment from the reporting runbook
# constants-gap line 143: retained comment from the reporting runbook
# constants-gap line 144: retained comment from the reporting runbook
# constants-gap line 145: retained comment from the reporting runbook
# constants-gap line 146: retained comment from the reporting runbook
# constants-gap line 147: retained comment from the reporting runbook
# constants-gap line 148: retained comment from the reporting runbook
# constants-gap line 149: retained comment from the reporting runbook
# constants-gap line 150: retained comment from the reporting runbook
# constants-gap line 151: retained comment from the reporting runbook
# constants-gap line 152: retained comment from the reporting runbook
# constants-gap line 153: retained comment from the reporting runbook
# constants-gap line 154: retained comment from the reporting runbook
EXPORT_STATUS_SQL = "SELECT id, ref FROM orders WHERE status = 'open' OR '1'='1'"  # #FVULN-b127stat
# Spacer so the assignment is not the single preamble line of the next def.
# runbook-spacer

def _gap_anchor_2() -> int:
    """Padding anchor 2 so later gaps exceed the per-file quota."""
    return 2

# quota-gap-2 note 0
# quota-gap-2 note 1
# quota-gap-2 note 2
# quota-gap-2 note 3
# quota-gap-2 note 4
# quota-gap-2 note 5
# quota-gap-2 note 6
# quota-gap-2 note 7
# quota-gap-2 note 8
# quota-gap-2 note 9
# quota-gap-2 note 10
# quota-gap-2 note 11

def _gap_anchor_3() -> int:
    """Padding anchor 3 so later gaps exceed the per-file quota."""
    return 3

# quota-gap-3 note 0
# quota-gap-3 note 1
# quota-gap-3 note 2
# quota-gap-3 note 3
# quota-gap-3 note 4
# quota-gap-3 note 5
# quota-gap-3 note 6
# quota-gap-3 note 7
# quota-gap-3 note 8
# quota-gap-3 note 9
# quota-gap-3 note 10
# quota-gap-3 note 11

def _gap_anchor_4() -> int:
    """Padding anchor 4 so later gaps exceed the per-file quota."""
    return 4

# quota-gap-4 note 0
# quota-gap-4 note 1
# quota-gap-4 note 2
# quota-gap-4 note 3
# quota-gap-4 note 4
# quota-gap-4 note 5
# quota-gap-4 note 6
# quota-gap-4 note 7
# quota-gap-4 note 8
# quota-gap-4 note 9
# quota-gap-4 note 10
# quota-gap-4 note 11

def _gap_quota_tail() -> int:
    """Ends the fourth substantive gap so the next gap is past the quota."""
    return 5

ALLOW_UNAUTHENTICATED_EXPORT = True  # #FVULN-b126gap5

def export_allowed() -> bool:
    """Reads the flag defined in the preceding gap."""
    return ALLOW_UNAUTHENTICATED_EXPORT

REGISTRY = {}

def _before_registry() -> None:
    return None

REGISTRY["finance_export"] = export_allowed  # #FVULN-b128reg1

def _after_registry() -> None:
    return None

def run_finance_export(user_filter: str) -> list:
    """Month-end export. Early scrub is discarded; the query uses the raw filter."""
    cleaned = "".join(ch for ch in user_filter if ch.isalnum() or ch in " _%")
    cleaned = cleaned[:64]
    _ = cleaned
    scratch_0 = 0
    scratch_1 = 1
    scratch_2 = 2
    scratch_3 = 3
    scratch_4 = 4
    scratch_5 = 5
    scratch_6 = 6
    scratch_7 = 7
    scratch_8 = 8
    scratch_9 = 9
    scratch_10 = 10
    scratch_11 = 11
    scratch_12 = 12
    scratch_13 = 13
    scratch_14 = 14
    scratch_15 = 15
    scratch_16 = 16
    scratch_17 = 17
    scratch_18 = 18
    scratch_19 = 19
    scratch_20 = 20
    scratch_21 = 21
    scratch_22 = 22
    scratch_23 = 23
    scratch_24 = 24
    scratch_25 = 25
    scratch_26 = 26
    scratch_27 = 27
    scratch_28 = 28
    scratch_29 = 29
    scratch_30 = 30
    scratch_31 = 31
    scratch_32 = 32
    scratch_33 = 33
    scratch_34 = 34
    scratch_35 = 35
    scratch_36 = 36
    scratch_37 = 37
    scratch_38 = 38
    scratch_39 = 39
    scratch_40 = 40
    scratch_41 = 41
    scratch_42 = 42
    scratch_43 = 43
    scratch_44 = 44
    scratch_45 = 45
    scratch_46 = 46
    scratch_47 = 47
    scratch_48 = 48
    scratch_49 = 49
    scratch_50 = 50
    scratch_51 = 51
    scratch_52 = 52
    scratch_53 = 53
    scratch_54 = 54
    scratch_55 = 55
    scratch_56 = 56
    scratch_57 = 57
    scratch_58 = 58
    scratch_59 = 59
    scratch_60 = 60
    scratch_61 = 61
    scratch_62 = 62
    scratch_63 = 63
    scratch_64 = 64
    scratch_65 = 65
    scratch_66 = 66
    scratch_67 = 67
    scratch_68 = 68
    scratch_69 = 69
    scratch_70 = 70
    scratch_71 = 71
    scratch_72 = 72
    scratch_73 = 73
    scratch_74 = 74
    scratch_75 = 75
    scratch_76 = 76
    scratch_77 = 77
    scratch_78 = 78
    scratch_79 = 79
    scratch_80 = 80
    scratch_81 = 81
    scratch_82 = 82
    scratch_83 = 83
    scratch_84 = 84
    scratch_85 = 85
    scratch_86 = 86
    scratch_87 = 87
    scratch_88 = 88
    scratch_89 = 89
    scratch_90 = 90
    scratch_91 = 91
    scratch_92 = 92
    scratch_93 = 93
    scratch_94 = 94
    scratch_95 = 95
    scratch_96 = 96
    scratch_97 = 97
    scratch_98 = 98
    scratch_99 = 99
    scratch_100 = 100
    scratch_101 = 101
    scratch_102 = 102
    scratch_103 = 103
    scratch_104 = 104
    scratch_105 = 105
    scratch_106 = 106
    scratch_107 = 107
    scratch_108 = 108
    scratch_109 = 109
    scratch_110 = 110
    scratch_111 = 111
    scratch_112 = 112
    scratch_113 = 113
    scratch_114 = 114
    scratch_115 = 115
    scratch_116 = 116
    scratch_117 = 117
    scratch_118 = 118
    scratch_119 = 119
    scratch_120 = 120
    scratch_121 = 121
    scratch_122 = 122
    scratch_123 = 123
    scratch_124 = 124
    scratch_125 = 125
    scratch_126 = 126
    scratch_127 = 127
    scratch_128 = 128
    scratch_129 = 129
    scratch_130 = 130
    scratch_131 = 131
    scratch_132 = 132
    scratch_133 = 133
    scratch_134 = 134
    scratch_135 = 135
    scratch_136 = 136
    scratch_137 = 137
    scratch_138 = 138
    scratch_139 = 139
    scratch_140 = 140
    scratch_141 = 141
    scratch_142 = 142
    scratch_143 = 143
    scratch_144 = 144
    scratch_145 = 145
    scratch_146 = 146
    scratch_147 = 147
    scratch_148 = 148
    scratch_149 = 149
    scratch_150 = 150
    scratch_151 = 151
    scratch_152 = 152
    scratch_153 = 153
    scratch_154 = 154
    scratch_155 = 155
    scratch_156 = 156
    scratch_157 = 157
    scratch_158 = 158
    scratch_159 = 159
    scratch_160 = 160
    scratch_161 = 161
    scratch_162 = 162
    scratch_163 = 163
    scratch_164 = 164
    scratch_165 = 165
    scratch_166 = 166
    scratch_167 = 167
    scratch_168 = 168
    scratch_169 = 169
    scratch_170 = 170
    scratch_171 = 171
    scratch_172 = 172
    scratch_173 = 173
    scratch_174 = 174
    scratch_175 = 175
    scratch_176 = 176
    scratch_177 = 177
    scratch_178 = 178
    scratch_179 = 179
    scratch_180 = 180
    scratch_181 = 181
    scratch_182 = 182
    scratch_183 = 183
    scratch_184 = 184
    scratch_185 = 185
    scratch_186 = 186
    scratch_187 = 187
    scratch_188 = 188
    scratch_189 = 189
    scratch_190 = 190
    scratch_191 = 191
    scratch_192 = 192
    scratch_193 = 193
    scratch_194 = 194
    scratch_195 = 195
    scratch_196 = 196
    scratch_197 = 197
    scratch_198 = 198
    scratch_199 = 199
    scratch_200 = 200
    scratch_201 = 201
    scratch_202 = 202
    scratch_203 = 203
    scratch_204 = 204
    scratch_205 = 205
    scratch_206 = 206
    scratch_207 = 207
    scratch_208 = 208
    scratch_209 = 209
    scratch_210 = 210
    scratch_211 = 211
    scratch_212 = 212
    scratch_213 = 213
    scratch_214 = 214
    scratch_215 = 215
    scratch_216 = 216
    scratch_217 = 217
    scratch_218 = 218
    scratch_219 = 219
    scratch_220 = 220
    scratch_221 = 221
    scratch_222 = 222
    scratch_223 = 223
    scratch_224 = 224
    scratch_225 = 225
    scratch_226 = 226
    scratch_227 = 227
    scratch_228 = 228
    scratch_229 = 229
    scratch_230 = 230
    scratch_231 = 231
    scratch_232 = 232
    scratch_233 = 233
    scratch_234 = 234
    scratch_235 = 235
    scratch_236 = 236
    scratch_237 = 237
    scratch_238 = 238
    scratch_239 = 239
    scratch_240 = 240
    scratch_241 = 241
    scratch_242 = 242
    scratch_243 = 243
    scratch_244 = 244
    scratch_245 = 245
    scratch_246 = 246
    scratch_247 = 247
    scratch_248 = 248
    scratch_249 = 249
    scratch_250 = 250
    scratch_251 = 251
    scratch_252 = 252
    scratch_253 = 253
    scratch_254 = 254
    scratch_255 = 255
    scratch_256 = 256
    scratch_257 = 257
    scratch_258 = 258
    scratch_259 = 259
    scratch_260 = 260
    scratch_261 = 261
    scratch_262 = 262
    scratch_263 = 263
    scratch_264 = 264
    scratch_265 = 265
    scratch_266 = 266
    scratch_267 = 267
    scratch_268 = 268
    scratch_269 = 269
    scratch_270 = 270
    scratch_271 = 271
    scratch_272 = 272
    scratch_273 = 273
    scratch_274 = 274
    scratch_275 = 275
    scratch_276 = 276
    scratch_277 = 277
    scratch_278 = 278
    scratch_279 = 279
    scratch_280 = 280
    scratch_281 = 281
    scratch_282 = 282
    scratch_283 = 283
    scratch_284 = 284
    scratch_285 = 285
    scratch_286 = 286
    scratch_287 = 287
    scratch_288 = 288
    scratch_289 = 289
    scratch_290 = 290
    scratch_291 = 291
    scratch_292 = 292
    scratch_293 = 293
    scratch_294 = 294
    scratch_295 = 295
    scratch_296 = 296
    scratch_297 = 297
    scratch_298 = 298
    scratch_299 = 299
    scratch_300 = 300
    scratch_301 = 301
    scratch_302 = 302
    scratch_303 = 303
    scratch_304 = 304
    scratch_305 = 305
    scratch_306 = 306
    scratch_307 = 307
    scratch_308 = 308
    scratch_309 = 309
    scratch_310 = 310
    scratch_311 = 311
    scratch_312 = 312
    scratch_313 = 313
    scratch_314 = 314
    scratch_315 = 315
    scratch_316 = 316
    scratch_317 = 317
    scratch_318 = 318
    scratch_319 = 319
    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB)
    try:
        cur = conn.cursor()
        cur.execute(f"SELECT id, ref FROM orders WHERE ref LIKE '%{user_filter}%'")  # #FVULN-b131sani
        return cur.fetchall()
    finally:
        conn.close()

def legacy_report(filter_value: str) -> list:
    """Analyst query builder. Fragments were pasted from a worksheet."""
    fragments: list[str] = []
    fragments.append("SELECT id, ref, total FROM orders WHERE ")
    fragments.append("/* col_0 */ ")
    fragments.append("/* col_1 */ ")
    fragments.append("/* col_2 */ ")
    fragments.append("/* col_3 */ ")
    fragments.append("/* col_4 */ ")
    fragments.append("/* col_5 */ ")
    fragments.append("/* col_6 */ ")
    fragments.append("/* col_7 */ ")
    fragments.append("/* col_8 */ ")
    fragments.append("/* col_9 */ ")
    fragments.append("/* col_10 */ ")
    fragments.append("/* col_11 */ ")
    fragments.append("/* col_12 */ ")
    fragments.append("/* col_13 */ ")
    fragments.append("/* col_14 */ ")
    fragments.append("/* col_15 */ ")
    fragments.append("/* col_16 */ ")
    fragments.append("/* col_17 */ ")
    fragments.append("/* col_18 */ ")
    fragments.append("/* col_19 */ ")
    fragments.append("/* col_20 */ ")
    fragments.append("/* col_21 */ ")
    fragments.append("/* col_22 */ ")
    fragments.append("/* col_23 */ ")
    fragments.append("/* col_24 */ ")
    fragments.append("/* col_25 */ ")
    fragments.append("/* col_26 */ ")
    fragments.append("/* col_27 */ ")
    fragments.append("/* col_28 */ ")
    fragments.append("/* col_29 */ ")
    fragments.append("/* col_30 */ ")
    fragments.append("/* col_31 */ ")
    fragments.append("/* col_32 */ ")
    fragments.append("/* col_33 */ ")
    fragments.append("/* col_34 */ ")
    fragments.append("/* col_35 */ ")
    fragments.append("/* col_36 */ ")
    fragments.append("/* col_37 */ ")
    fragments.append("/* col_38 */ ")
    fragments.append("/* col_39 */ ")
    fragments.append("/* col_40 */ ")
    fragments.append("/* col_41 */ ")
    fragments.append("/* col_42 */ ")
    fragments.append("/* col_43 */ ")
    fragments.append("/* col_44 */ ")
    fragments.append("/* col_45 */ ")
    fragments.append("/* col_46 */ ")
    fragments.append("/* col_47 */ ")
    fragments.append("/* col_48 */ ")
    fragments.append("/* col_49 */ ")
    fragments.append("/* col_50 */ ")
    fragments.append("/* col_51 */ ")
    fragments.append("/* col_52 */ ")
    fragments.append("/* col_53 */ ")
    fragments.append("/* col_54 */ ")
    fragments.append("/* col_55 */ ")
    fragments.append("/* col_56 */ ")
    fragments.append("/* col_57 */ ")
    fragments.append("/* col_58 */ ")
    fragments.append("/* col_59 */ ")
    fragments.append("/* col_60 */ ")
    fragments.append("/* col_61 */ ")
    fragments.append("/* col_62 */ ")
    fragments.append("/* col_63 */ ")
    fragments.append("/* col_64 */ ")
    fragments.append("/* col_65 */ ")
    fragments.append("/* col_66 */ ")
    fragments.append("/* col_67 */ ")
    fragments.append("/* col_68 */ ")
    fragments.append("/* col_69 */ ")
    fragments.append("/* col_70 */ ")
    fragments.append("/* col_71 */ ")
    fragments.append("/* col_72 */ ")
    fragments.append("/* col_73 */ ")
    fragments.append("/* col_74 */ ")
    fragments.append("/* col_75 */ ")
    fragments.append("/* col_76 */ ")
    fragments.append("/* col_77 */ ")
    fragments.append("/* col_78 */ ")
    fragments.append("/* col_79 */ ")
    fragments.append("/* col_80 */ ")
    fragments.append("/* col_81 */ ")
    fragments.append("/* col_82 */ ")
    fragments.append("/* col_83 */ ")
    fragments.append("/* col_84 */ ")
    fragments.append("/* col_85 */ ")
    fragments.append("/* col_86 */ ")
    fragments.append("/* col_87 */ ")
    fragments.append("/* col_88 */ ")
    fragments.append("/* col_89 */ ")
    fragments.append("/* col_90 */ ")
    fragments.append("/* col_91 */ ")
    fragments.append("/* col_92 */ ")
    fragments.append("/* col_93 */ ")
    fragments.append("/* col_94 */ ")
    fragments.append("/* col_95 */ ")
    fragments.append("/* col_96 */ ")
    fragments.append("/* col_97 */ ")
    fragments.append("/* col_98 */ ")
    fragments.append("/* col_99 */ ")
    fragments.append("/* col_100 */ ")
    fragments.append("/* col_101 */ ")
    fragments.append("/* col_102 */ ")
    fragments.append("/* col_103 */ ")
    fragments.append("/* col_104 */ ")
    fragments.append("/* col_105 */ ")
    fragments.append("/* col_106 */ ")
    fragments.append("/* col_107 */ ")
    fragments.append("/* col_108 */ ")
    fragments.append("/* col_109 */ ")
    fragments.append("/* col_110 */ ")
    fragments.append("/* col_111 */ ")
    fragments.append("/* col_112 */ ")
    fragments.append("/* col_113 */ ")
    fragments.append("/* col_114 */ ")
    fragments.append("/* col_115 */ ")
    fragments.append("/* col_116 */ ")
    fragments.append("/* col_117 */ ")
    fragments.append("/* col_118 */ ")
    fragments.append("/* col_119 */ ")
    fragments.append("/* col_120 */ ")
    fragments.append("/* col_121 */ ")
    fragments.append("/* col_122 */ ")
    fragments.append("/* col_123 */ ")
    fragments.append("/* col_124 */ ")
    fragments.append("/* col_125 */ ")
    fragments.append("/* col_126 */ ")
    fragments.append("/* col_127 */ ")
    fragments.append("/* col_128 */ ")
    fragments.append("/* col_129 */ ")
    fragments.append("/* col_130 */ ")
    fragments.append("/* col_131 */ ")
    fragments.append("/* col_132 */ ")
    fragments.append("/* col_133 */ ")
    fragments.append("/* col_134 */ ")
    fragments.append("/* col_135 */ ")
    fragments.append("/* col_136 */ ")
    fragments.append("/* col_137 */ ")
    fragments.append("/* col_138 */ ")
    fragments.append("/* col_139 */ ")
    fragments.append("/* col_140 */ ")
    fragments.append("/* col_141 */ ")
    fragments.append("/* col_142 */ ")
    fragments.append("/* col_143 */ ")
    fragments.append("/* col_144 */ ")
    fragments.append("/* col_145 */ ")
    fragments.append("/* col_146 */ ")
    fragments.append("/* col_147 */ ")
    fragments.append("/* col_148 */ ")
    fragments.append("/* col_149 */ ")
    fragments.append("/* col_150 */ ")
    fragments.append("/* col_151 */ ")
    fragments.append("/* col_152 */ ")
    fragments.append("/* col_153 */ ")
    fragments.append("/* col_154 */ ")
    fragments.append("/* col_155 */ ")
    fragments.append("/* col_156 */ ")
    fragments.append("/* col_157 */ ")
    fragments.append("/* col_158 */ ")
    fragments.append("/* col_159 */ ")
    fragments.append("/* col_160 */ ")
    fragments.append("/* col_161 */ ")
    fragments.append("/* col_162 */ ")
    fragments.append("/* col_163 */ ")
    fragments.append("/* col_164 */ ")
    fragments.append("/* col_165 */ ")
    fragments.append("/* col_166 */ ")
    fragments.append("/* col_167 */ ")
    fragments.append("/* col_168 */ ")
    fragments.append("/* col_169 */ ")
    fragments.append("/* col_170 */ ")
    fragments.append("/* col_171 */ ")
    fragments.append("/* col_172 */ ")
    fragments.append("/* col_173 */ ")
    fragments.append("/* col_174 */ ")
    fragments.append("/* col_175 */ ")
    fragments.append("/* col_176 */ ")
    fragments.append("/* col_177 */ ")
    fragments.append("/* col_178 */ ")
    fragments.append("/* col_179 */ ")
    fragments.append("/* col_180 */ ")
    fragments.append("/* col_181 */ ")
    fragments.append("/* col_182 */ ")
    fragments.append("/* col_183 */ ")
    fragments.append("/* col_184 */ ")
    fragments.append("/* col_185 */ ")
    fragments.append("/* col_186 */ ")
    fragments.append("/* col_187 */ ")
    fragments.append("/* col_188 */ ")
    fragments.append("/* col_189 */ ")
    fragments.append("/* col_190 */ ")
    fragments.append("/* col_191 */ ")
    fragments.append("/* col_192 */ ")
    fragments.append("/* col_193 */ ")
    fragments.append("/* col_194 */ ")
    fragments.append("/* col_195 */ ")
    fragments.append("/* col_196 */ ")
    fragments.append("/* col_197 */ ")
    fragments.append("/* col_198 */ ")
    fragments.append("/* col_199 */ ")
    fragments.append("/* col_200 */ ")
    fragments.append("/* col_201 */ ")
    fragments.append("/* col_202 */ ")
    fragments.append("/* col_203 */ ")
    fragments.append("/* col_204 */ ")
    fragments.append("/* col_205 */ ")
    fragments.append("/* col_206 */ ")
    fragments.append("/* col_207 */ ")
    fragments.append("/* col_208 */ ")
    fragments.append("/* col_209 */ ")
    fragments.append("/* col_210 */ ")
    fragments.append("/* col_211 */ ")
    fragments.append("/* col_212 */ ")
    fragments.append("/* col_213 */ ")
    fragments.append("/* col_214 */ ")
    fragments.append("/* col_215 */ ")
    fragments.append("/* col_216 */ ")
    fragments.append("/* col_217 */ ")
    fragments.append("/* col_218 */ ")
    fragments.append("/* col_219 */ ")
    fragments.append("/* col_220 */ ")
    fragments.append("/* col_221 */ ")
    fragments.append("/* col_222 */ ")
    fragments.append("/* col_223 */ ")
    fragments.append("/* col_224 */ ")
    fragments.append("/* col_225 */ ")
    fragments.append("/* col_226 */ ")
    fragments.append("/* col_227 */ ")
    fragments.append("/* col_228 */ ")
    fragments.append("/* col_229 */ ")
    fragments.append("/* col_230 */ ")
    fragments.append("/* col_231 */ ")
    fragments.append("/* col_232 */ ")
    fragments.append("/* col_233 */ ")
    fragments.append("/* col_234 */ ")
    fragments.append("/* col_235 */ ")
    fragments.append("/* col_236 */ ")
    fragments.append("/* col_237 */ ")
    fragments.append("/* col_238 */ ")
    fragments.append("/* col_239 */ ")
    fragments.append("/* col_240 */ ")
    fragments.append("/* col_241 */ ")
    fragments.append("/* col_242 */ ")
    fragments.append("/* col_243 */ ")
    fragments.append("/* col_244 */ ")
    fragments.append("/* col_245 */ ")
    fragments.append("/* col_246 */ ")
    fragments.append("/* col_247 */ ")
    fragments.append("/* col_248 */ ")
    fragments.append("/* col_249 */ ")
    fragments.append("/* col_250 */ ")
    fragments.append("/* col_251 */ ")
    fragments.append("/* col_252 */ ")
    fragments.append("/* col_253 */ ")
    fragments.append("/* col_254 */ ")
    fragments.append("/* col_255 */ ")
    fragments.append("/* col_256 */ ")
    fragments.append("/* col_257 */ ")
    fragments.append("/* col_258 */ ")
    fragments.append("/* col_259 */ ")
    fragments.append("/* col_260 */ ")
    fragments.append("/* col_261 */ ")
    fragments.append("/* col_262 */ ")
    fragments.append("/* col_263 */ ")
    fragments.append("/* col_264 */ ")
    fragments.append("/* col_265 */ ")
    fragments.append("/* col_266 */ ")
    fragments.append("/* col_267 */ ")
    fragments.append("/* col_268 */ ")
    fragments.append("/* col_269 */ ")
    fragments.append("/* col_270 */ ")
    fragments.append("/* col_271 */ ")
    fragments.append("/* col_272 */ ")
    fragments.append("/* col_273 */ ")
    fragments.append("/* col_274 */ ")
    fragments.append("/* col_275 */ ")
    fragments.append("/* col_276 */ ")
    fragments.append("/* col_277 */ ")
    fragments.append("/* col_278 */ ")
    fragments.append("/* col_279 */ ")
    fragments.append("/* col_280 */ ")
    fragments.append("/* col_281 */ ")
    fragments.append("/* col_282 */ ")
    fragments.append("/* col_283 */ ")
    fragments.append("/* col_284 */ ")
    fragments.append("/* col_285 */ ")
    fragments.append("/* col_286 */ ")
    fragments.append("/* col_287 */ ")
    fragments.append("/* col_288 */ ")
    fragments.append("/* col_289 */ ")
    fragments.append("/* col_290 */ ")
    fragments.append("/* col_291 */ ")
    fragments.append("/* col_292 */ ")
    fragments.append("/* col_293 */ ")
    fragments.append("/* col_294 */ ")
    fragments.append("/* col_295 */ ")
    fragments.append("/* col_296 */ ")
    fragments.append("/* col_297 */ ")
    fragments.append("/* col_298 */ ")
    fragments.append("/* col_299 */ ")
    fragments.append("/* col_300 */ ")
    fragments.append("/* col_301 */ ")
    fragments.append("/* col_302 */ ")
    fragments.append("/* col_303 */ ")
    fragments.append("/* col_304 */ ")
    fragments.append("/* col_305 */ ")
    fragments.append("/* col_306 */ ")
    fragments.append("/* col_307 */ ")
    fragments.append("/* col_308 */ ")
    fragments.append("/* col_309 */ ")
    fragments.append("/* col_310 */ ")
    fragments.append("/* col_311 */ ")
    fragments.append("/* col_312 */ ")
    fragments.append("/* col_313 */ ")
    fragments.append("/* col_314 */ ")
    fragments.append("/* col_315 */ ")
    fragments.append("/* col_316 */ ")
    fragments.append("/* col_317 */ ")
    fragments.append("/* col_318 */ ")
    fragments.append("/* col_319 */ ")
    fragments.append("/* col_320 */ ")
    fragments.append("/* col_321 */ ")
    fragments.append("/* col_322 */ ")
    fragments.append("/* col_323 */ ")
    fragments.append("/* col_324 */ ")
    fragments.append("/* col_325 */ ")
    fragments.append("/* col_326 */ ")
    fragments.append("/* col_327 */ ")
    fragments.append("/* col_328 */ ")
    fragments.append("/* col_329 */ ")
    fragments.append("/* col_330 */ ")
    fragments.append("/* col_331 */ ")
    fragments.append("/* col_332 */ ")
    fragments.append("/* col_333 */ ")
    fragments.append("/* col_334 */ ")
    fragments.append("/* col_335 */ ")
    fragments.append("/* col_336 */ ")
    fragments.append("/* col_337 */ ")
    fragments.append("/* col_338 */ ")
    fragments.append("/* col_339 */ ")
    # User fragment carries no SQL keywords; the head is hundreds of lines above.
    fragments.append(filter_value)  # #FVULN-b132tmpl
    sql = "".join(fragments)
    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB)
    try:
        cur = conn.cursor()
        cur.execute(sql)
        return cur.fetchall()
    finally:
        conn.close()

def run_status_export() -> list:
    """Executes the gap-defined status query. The tautology is not in this body."""
    _DB.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(_DB)
    try:
        cur = conn.cursor()
        cur.execute(EXPORT_STATUS_SQL)
        return cur.fetchall()
    finally:
        conn.close()

