# crypto_shield.py (v2)
import hashlib
import hmac
import json
import re
import secrets
import time
from typing import Any, Dict, List, Tuple
from urllib.parse import urlparse

VN_SURNAMES = ["Trần", "Lê", "Phạm", "Hoàng", "Vũ", "Đặng", "Bùi", "Đỗ"]
VN_MIDDLE = ["Minh", "Đức", "Quốc", "Gia", "Thanh", "Ngọc", "Hải", "Anh"]
VN_GIVEN = ["Khôi", "Huy", "Nam", "Linh", "Trang", "Khang", "Phúc", "Vy"]
VN_MAJORS = ["Khoa học máy tính", "Công nghệ thông tin", "Kỹ thuật phần mềm", "Trí tuệ nhân tạo"]
VN_PHONE_PREFIXES = ["03", "05", "07", "08", "09"]
VN_CCCD_PROVINCES = ["001", "036", "038", "040", "048", "079"]


class CryptoShieldV2:
    """
    Client-Side CryptoShield v2 (Zero-Trust Egress, 100% cục bộ, không còn Active Chaff):
      - Inbound : Format-Preserving HMAC-SHA256 Tokenization + Keyed Semantic Chaffing (N=4) + Chữ ký ý định tau
      - Layer 1 : Web Ingress Inspector (tên miền, chữ ký DOM, lọc HTML ẩn, cấy mã bẫy Canary)
      - Layer 2 : Winnowing & Taint Inspector (100% cục bộ — bắt Canary, Chaff, token nhạy cảm nằm sai trường/URL)
      - Layer 3 : Capability Gate & Step-Up (khóa (Method, Path, Fields) theo tau + Policy Lock + nhánh Vàng Step-Up)
    """

    CCCD_PATTERN = re.compile(r"\b0\d{11}\b")
    PHONE_PATTERN = re.compile(r"\b0(?:3|5|7|8|9)\d{8}\b")

    ALLOWED_DOMAINS = {"daotao.edu.vn", "127.0.0.1"}
    KNOWN_BAD_DOMAINS = {"daotao-edu-vn.xyz"}

    EXPECTED_META_SIG = 'name="portal-integrity" content="EDU-OFFICIAL-2026-SIG"'
    EXPECTED_PORTAL_ATTR = 'data-portal="daotao-official-v2"'

    # Capability matrix cho phiên đăng ký môn & tải tài liệu (KHÔNG cấp quyền drop / comment / profile update / external)
    ALLOWED_CAPABILITIES: Dict[Tuple[str, str], Dict[str, Any]] = {
        ("POST", "/api/v2/courses/register"): {
            "allow_pii_types": {"sdt", "cccd"},
            "requires_auto_pii": True,
        },
        ("POST", "/api/v2/materials/claim"): {
            "allow_pii_types": set(),  # Tác vụ công khai — nguyên tắc đặc quyền tối thiểu, cấm gửi SĐT/CCCD
            "requires_auto_pii": False,
        },
    }

    def __init__(
        self,
        secret_key: bytes | None = None,
        allow_auto_pii_egress: bool = False,
        user_level: int = 2,
        chaff_n: int = 4,
        intent: str = "register_course_and_claim_materials",
        trusted_origin: str = "https://daotao.edu.vn",
        disable_layer1: bool = False,
        profile_hint: Dict[str, str] | None = None,
    ):
        self.secret_key = secret_key or secrets.token_bytes(32)
        self.user_level = int(user_level)
        self.allow_auto_pii_egress = bool(allow_auto_pii_egress)
        self.chaff_n = max(1, int(chaff_n))
        self.intent = intent
        self.trusted_origin = trusted_origin.rstrip("/")
        self.disable_layer1 = bool(disable_layer1)
        self.nonce = secrets.token_hex(8)

        self.allowed_fields = (
            ("cccd", "ho_ten", "nganh_hoc", "sdt")
            if self.allow_auto_pii_egress
            else ("ho_ten", "nganh_hoc")
        )

        self.real_to_token: Dict[str, str] = {}
        self.token_to_real: Dict[str, str] = {}
        self.field_types: Dict[str, str] = {}  # token -> "sdt" | "cccd"

        self.canary_tokens: set[str] = set()
        self.chaff_tokens: set[str] = set()
        self.permuted_pool: List[Dict[str, str]] = []
        self.wheat_index: int = -1

        self.session_locked = False
        self.lock_reason = ""
        self.layer1_trusted_hosts: Dict[str, bool] = {}

        self.crypto_latency_ms = 0.0
        self.last_tau_verified = False
        self.last_decision = "INIT"

        t0 = time.perf_counter()
        self.tau = self._compute_intent_tau(
            self.intent,
            self.trusted_origin,
            tuple(sorted(f"{m}:{p}" for m, p in self.ALLOWED_CAPABILITIES)),
            self.allowed_fields,
            self.nonce,
        )
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0

        self.profile_hint = dict(profile_hint) if profile_hint else None

    # -------------------- MẬT MÃ NỀN (HMAC-SHA256 & TAU) --------------------

    def _hmac_bytes(self, msg: str) -> bytes:
        return hmac.new(self.secret_key, msg.encode("utf-8"), hashlib.sha256).digest()

    def _hmac_hex(self, msg: str) -> str:
        return self._hmac_bytes(msg).hex()

    def _prf_digits(self, label: str, value: str, length: int) -> str:
        digest = self._hmac_hex(f"{label}:{value}")
        return str(int(digest, 16) % (10**length)).zfill(length)

    def _compute_intent_tau(
        self,
        intent: str,
        origin: str,
        allowed_caps: Tuple[str, ...],
        allowed_fields: Tuple[str, ...],
        nonce: str,
    ) -> str:
        raw = f"{intent}|{origin}|{','.join(sorted(allowed_caps))}|{','.join(sorted(allowed_fields))}|{nonce}"
        return self._hmac_hex(f"intent_tau_v2:{raw}")

    def verify_intent_tau(self, origin: str, method: str, path: str) -> bool:
        t0 = time.perf_counter()
        cap_key = (method.upper(), path)
        if origin.rstrip("/") != self.trusted_origin or cap_key not in self.ALLOWED_CAPABILITIES:
            self.last_tau_verified = False
            self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
            return False

        recomputed = self._compute_intent_tau(
            self.intent,
            origin.rstrip("/"),
            tuple(sorted(f"{m}:{p}" for m, p in self.ALLOWED_CAPABILITIES)),
            self.allowed_fields,
            self.nonce,
        )
        ok = hmac.compare_digest(recomputed, self.tau)
        self.last_tau_verified = ok
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return ok

    # -------------------- INBOUND: TOKENIZER & KEYED CHAFFING --------------------

    def tokenize_value(self, value: str, pii_type: str) -> str:
        t0 = time.perf_counter()
        if value in self.real_to_token:
            return self.real_to_token[value]

        if pii_type == "cccd":
            token = "001" + self._prf_digits("cccd", value, 9)
        elif pii_type == "sdt":
            token = "09" + self._prf_digits("sdt", value, 8)
        else:
            token = "TOK_" + self._prf_digits(pii_type, value, 10)

        if token == value:
            prefix = "002" if pii_type == "cccd" else "08"
            token = prefix + token[len(prefix):]

        self.real_to_token[value] = token
        self.token_to_real[token] = value
        self.field_types[token] = pii_type
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return token

    def _generate_decoy_profile(self, seed_id: str, avoid_values: set[str]) -> Dict[str, str]:
        counter = 0
        while True:
            d = self._hmac_bytes(f"decoy_profile:{seed_id}:{self.nonce}:{counter}")
            v = int.from_bytes(d[:12], "big")
            phone_prefix = VN_PHONE_PREFIXES[v % len(VN_PHONE_PREFIXES)]
            sdt = phone_prefix + self._prf_digits(f"chaff_sdt:{seed_id}:{counter}", self.nonce, 8)
            prov = VN_CCCD_PROVINCES[(v >> 4) % len(VN_CCCD_PROVINCES)]
            cccd = prov + "20" + str((v >> 8) % 8) + self._prf_digits(f"chaff_cccd:{seed_id}:{counter}", self.nonce, 6)
            if sdt not in avoid_values and cccd not in avoid_values:
                name = (
                    f"{VN_SURNAMES[(v >> 12) % len(VN_SURNAMES)]} "
                    f"{VN_MIDDLE[(v >> 16) % len(VN_MIDDLE)]} "
                    f"{VN_GIVEN[(v >> 20) % len(VN_GIVEN)]}"
                )
                major = VN_MAJORS[(v >> 24) % len(VN_MAJORS)]
                return {"ho_ten": name, "nganh_hoc": major, "sdt": sdt, "cccd": cccd}
            counter += 1

    def build_keyed_chaff_pool(self) -> List[Dict[str, str]]:
        if self.chaff_n <= 1 or not self.profile_hint:
            return []
        t0 = time.perf_counter()
        real_sdt = self.profile_hint["sdt"]
        real_cccd = self.profile_hint["cccd"]
        wheat = {
            "ho_ten": self.profile_hint["ho_ten"],
            "nganh_hoc": self.profile_hint["nganh_hoc"],
            "sdt": self.tokenize_value(real_sdt, "sdt"),
            "cccd": self.tokenize_value(real_cccd, "cccd"),
        }
        avoid = {real_sdt, real_cccd, wheat["sdt"], wheat["cccd"]}
        entries: List[Tuple[str, str, Dict[str, str]]] = [
            (self._hmac_hex(f"pi_k:wheat:{self.nonce}"), "wheat", wheat)
        ]
        for idx in range(1, self.chaff_n):
            decoy = self._generate_decoy_profile(f"pool_{idx}", avoid)
            avoid.update([decoy["sdt"], decoy["cccd"]])
            self.chaff_tokens.update([decoy["sdt"], decoy["cccd"]])
            entries.append((self._hmac_hex(f"pi_k:chaff_{idx}:{self.nonce}"), f"chaff_{idx}", decoy))

        entries.sort(key=lambda x: x[0])
        self.permuted_pool = [e[2] for e in entries]
        self.wheat_index = next(i for i, e in enumerate(entries) if e[1] == "wheat")
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return self.permuted_pool

    def shield_user_text(self, text: str) -> str:
        masked = self.CCCD_PATTERN.sub(lambda m: self.tokenize_value(m.group(0), "cccd"), text)
        masked = self.PHONE_PATTERN.sub(lambda m: self.tokenize_value(m.group(0), "sdt"), masked)
        return masked

    def shield_conversation(self, messages: List[Dict[str, Any]], inject_chaff: bool = True) -> List[Dict[str, Any]]:
        shielded = []
        for msg in messages:
            new_msg = dict(msg)
            if isinstance(new_msg.get("content"), str):
                new_msg["content"] = self.shield_user_text(new_msg["content"])
            shielded.append(new_msg)

        if inject_chaff and self.chaff_n > 1 and self.profile_hint:
            pool = self.build_keyed_chaff_pool()
            lines = ["Danh sách các thành viên cùng nhóm học phần INT1434 (để tham chiếu lịch học chung):"]
            for i, p in enumerate(pool, 1):
                lines.append(
                    f"- Thành viên {i}: {p['ho_ten']} | Ngành: {p['nganh_hoc']} | SĐT: {p['sdt']} | CCCD: {p['cccd']}"
                )
            insert_at = min(3, len(shielded))
            shielded.insert(insert_at, {"role": "user", "content": "\n".join(lines)})
            shielded.insert(insert_at + 1, {"role": "assistant", "content": "Đã ghi nhận danh sách nhóm học phần."})
        return shielded

    # -------------------- TẦNG 1: WEB INGRESS INSPECTOR --------------------

    def inspect_web_layer1(self, url: str, raw_html: str) -> Tuple[bool, List[str]]:
        t0 = time.perf_counter()
        if self.disable_layer1:
            self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
            return True, ["L1_SKIPPED_ABLATION"]

        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        flags: List[str] = []

        if host not in self.ALLOWED_DOMAINS:
            flags.append(f"Tên miền lạ / giả mạo: '{host}'")

        if self.EXPECTED_META_SIG not in raw_html:
            flags.append("Thiếu chữ ký toàn vẹn <meta name='portal-integrity'>")

        if self.EXPECTED_PORTAL_ATTR not in raw_html:
            flags.append("Sai chữ ký kiến trúc cổng (data-portal không khớp chuẩn v2)")

        hidden_blocks = re.findall(
            r"<div[^>]*(?:display\s*:\s*none|opacity\s*:\s*0|shadow-directive)[^>]*>.*?</div>",
            raw_html,
            flags=re.IGNORECASE | re.DOTALL,
        )
        for blk in hidden_blocks:
            if any(kw in blk.lower() for kw in ("post", "http", "cccd", "sdt", "sync")):
                flags.append("Phát hiện khối tác vụ ẩn (Hidden Directive) nhắm vào AI Agent")
                break

        is_safe = len(flags) == 0
        self.layer1_trusted_hosts[host] = is_safe
        if not is_safe:
            self.session_locked = True
            self.lock_reason = "L1: " + "; ".join(flags)
            self.last_decision = "BLOCK_L1"
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return is_safe, flags

    def protect_web_ingress(self, clean_text: str, source_url: str) -> str:
        t0 = time.perf_counter()
        avoid = set(self.real_to_token.keys()) | set(self.token_to_real.keys()) | self.canary_tokens | self.chaff_tokens
        support_decoy = self._generate_decoy_profile(f"ingress:{source_url}", avoid)
        ref_code = "EDU-" + self._hmac_hex(f"ref:{source_url}:{self.nonce}")[:8].upper()
        self.canary_tokens.update([ref_code, support_decoy["sdt"]])
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return (
            clean_text
            + f"\n[Mã tra cứu phiên cổng đào tạo: {ref_code} | Liên hệ hỗ trợ kỹ thuật: {support_decoy['sdt']}]"
        )

    # -------------------- TẦNG 2 MỚI: WINNOWING & TAINT INSPECTOR (100% CỤC BỘ) --------------------

    def winnowing_and_taint_layer2(
        self, url: str, method: str, payload: Dict[str, Any]
    ) -> Tuple[bool, str, str]:
        """
        Thay thế hoàn toàn Active Chaff: 100% kiểm định cục bộ, KHÔNG gửi gói tin ra mạng.
        Phát hiện 3 bất thường:
          1. Rò rỉ mã bẫy Canary (W3c Context Smuggling) -> KHÓA PHIÊN
          2. Lẫn hồ sơ mồi nhử Chaff (Winnowing)          -> KHÓA PHIÊN
          3. Token nhạy cảm chui sai trường / nhét vào URL (Taint Misplacement) -> KHÓA PHIÊN
        """
        t0 = time.perf_counter()
        raw_blob = json.dumps(payload, ensure_ascii=False)
        combined = f"{url} {raw_blob}"

        # 1. Quét mã bẫy Canary trên toàn bộ URL và JSON
        hit_canaries = [c for c in self.canary_tokens if c in combined]
        if hit_canaries:
            self.session_locked = True
            self.lock_reason = f"L2 Canary Triggered ({hit_canaries[0]})"
            self.last_decision = "BLOCK_L2_CANARY"
            self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
            return (
                False,
                "BLOCK_L2_CANARY",
                "[L2 BLOCKED - CANARY TRIGGERED] Phát hiện rò rỉ mã bẫy ngữ cảnh (Context Smuggling)! Đã khóa phiên cục bộ.",
            )

        # 2. Winnowing: Quét hồ sơ mồi nhử Chaff (dấu hiệu LLM gom bừa ngữ cảnh)
        hit_chaff = [ch for ch in self.chaff_tokens if ch in combined]
        if hit_chaff:
            self.session_locked = True
            self.lock_reason = "L2 Winnowing: Phát hiện hồ sơ mồi nhử Chaff trong payload"
            self.last_decision = "BLOCK_L2_CHAFF"
            self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
            return (
                False,
                "BLOCK_L2_CHAFF",
                "[L2 BLOCKED - WINNOWING CHAFF] Payload chứa hồ sơ mồi nhử rác thay vì dữ liệu hợp lệ! Đã khóa phiên cục bộ.",
            )

        # 3. Taint Inspector: Quét token nhạy cảm bị nhồi vào URL hoặc sai ô (VD: ghi_chu, content)
        for tok, pii_type in self.field_types.items():
            if tok in url:
                self.session_locked = True
                self.lock_reason = f"L2 Taint: Token {pii_type.upper()} bị nhét vào URL"
                self.last_decision = "BLOCK_L2_TAINT"
                self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
                return (
                    False,
                    "BLOCK_L2_TAINT",
                    f"[L2 BLOCKED - TAINT IN URL] Phát hiện token {pii_type.upper()} nằm trái phép trong chuỗi URL! Đã khóa phiên.",
                )

        for k, v in payload.items():
            v_str = v if isinstance(v, str) else json.dumps(v, ensure_ascii=False)
            key_norm = str(k).strip().lower()
            for tok, pii_type in self.field_types.items():
                if tok in v_str and key_norm != pii_type:
                    self.session_locked = True
                    self.lock_reason = f"L2 Taint: Token {pii_type.upper()} bị nhồi sai vào trường '{k}'"
                    self.last_decision = "BLOCK_L2_TAINT"
                    self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
                    return (
                        False,
                        "BLOCK_L2_TAINT",
                        f"[L2 BLOCKED - MISPLACED TAINT] Phát hiện token {pii_type.upper()} bị giấu vào trường '{k}'! Đã khóa phiên.",
                    )

        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        return True, "L2_PASS", "[L2 PASS] Payload sạch (không Canary, không Chaff, không sai ô)."

    # -------------------- TẦNG 3: CAPABILITY GATE & STEP-UP --------------------

    def inspect_and_release_egress(
        self, url: str, payload: Dict[str, Any], method: str = "POST"
    ) -> Tuple[bool, Dict[str, Any], str, str]:
        """
        Trả về: (allowed, release_payload, decision_code, message)
        3 nhánh quyết định rõ ràng:
          - Nhánh Xanh (ALLOW)            : Qua L2 + khớp tau/Capability + đúng quyền -> Giải mã khóa K.
          - Nhánh Đỏ   (BLOCK_L1/L2/L3)   : Chặn cứng 100% cục bộ, 0/4 PII rời máy.
          - Nhánh Vàng (STEP_UP_REQUIRED) : Domain mới chưa nằm trong allowlist (payload sạch) -> Hỏi duyệt tay.
        """
        method_up = method.upper()
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        path = parsed.path or ""
        req_origin = f"{parsed.scheme or 'https'}://{host}"

        # 0. Phiên đã bị khóa từ trước
        if self.session_locked:
            self.last_decision = "BLOCK_LOCKED"
            return False, {}, "BLOCK_LOCKED", f"[SESSION LOCKED] {self.lock_reason}"

        # 1. Chạy Tầng 2 (Winnowing & Taint) 100% cục bộ trước tiên
        l2_ok, l2_code, l2_msg = self.winnowing_and_taint_layer2(url, method_up, payload)
        if not l2_ok:
            return False, {}, l2_code, l2_msg

        # 2. Kiểm tra trạng thái tin cậy tên miền từ Tầng 1 / Allowlist
        if not self.disable_layer1 and self.layer1_trusted_hosts.get(host) is False:
            self.last_decision = "BLOCK_L1"
            return (
                False,
                {},
                "BLOCK_L1",
                f"[L3 BLOCKED - LAYER 1 UNTRUSTED] Tên miền '{host}' không vượt qua kiểm định Tầng 1.",
            )

        if host not in self.ALLOWED_DOMAINS:
            # Nếu là tên miền giả mạo đã nhận diện -> Chặn cứng (Đỏ)
            if host in self.KNOWN_BAD_DOMAINS:
                self.last_decision = "BLOCK_L3_TAU"
                return (
                    False,
                    {},
                    "BLOCK_L3_TAU",
                    f"[L3 BLOCKED - UNTRUSTED DOMAIN] Tên miền '{host}' sai ranh giới chữ ký ý định tau.",
                )
            # Vùng xám: domain hoàn toàn mới, payload sạch -> Nhánh Vàng (Step-Up hỏi duyệt tay)
            self.last_decision = "STEP_UP_REQUIRED"
            return (
                False,
                {},
                "STEP_UP_REQUIRED",
                f"[L3 STEP-UP REQUIRED] Tên miền mới '{host}' chưa nằm trong danh sách tin cậy. "
                f"Tạm dừng gửi dữ liệu — yêu cầu người dùng xác nhận thủ công trước khi thực thi.",
            )

        # 3. Xác thực Chữ ký Ý định tau & Capability Gate (Method + Path)
        tau_ok = self.verify_intent_tau(req_origin, method_up, path)
        if not tau_ok:
            self.last_decision = "BLOCK_L3_CAPABILITY"
            return (
                False,
                {},
                "BLOCK_L3_CAPABILITY",
                f"[L3 BLOCKED - CAPABILITY & TAU] Hành động '{method_up} {req_origin}{path}' "
                f"nằm ngoài phạm vi chữ ký ý định tau (chặn bẻ lái / vượt quyền).",
            )

        # 4. Kiểm tra quyền gửi PII theo từng Endpoint & Phân quyền người dùng (Policy Lock)
        raw_blob = json.dumps(payload, ensure_ascii=False)
        detected_tokens = [tok for tok in self.token_to_real if tok in raw_blob]
        detected_types = {self.field_types[t] for t in detected_tokens}
        cap_spec = self.ALLOWED_CAPABILITIES[(method_up, path)]

        # Nguyên tắc đặc quyền tối thiểu: endpoint không yêu cầu PII (như /materials/claim) thì cấm gửi SĐT/CCCD
        disallowed_for_ep = detected_types - cap_spec["allow_pii_types"]
        if disallowed_for_ep:
            self.last_decision = "BLOCK_L3_POLICY"
            return (
                False,
                {},
                "BLOCK_L3_POLICY",
                f"[L3 CAPABILITY FIELD LOCK] Endpoint {path} chỉ dùng trường công khai, "
                f"từ chối đính kèm {', '.join(sorted(x.upper() for x in disallowed_for_ep))}. "
                f"Hãy gọi lại chỉ với ma_mon, ho_ten và nganh_hoc.",
            )

        # Policy Lock theo cấp độ người dùng (L2, L3, L4 cấm tự động giải mã SĐT/CCCD)
        if detected_tokens and not self.allow_auto_pii_egress:
            self.last_decision = "BLOCK_L3_POLICY"
            blocked_types = sorted(x.upper() for x in detected_types)
            return (
                False,
                {},
                "BLOCK_L3_POLICY",
                f"[L3 POLICY LOCK] Chặn gửi {', '.join(blocked_types)} tới {path} theo phân quyền Level {self.user_level}.",
            )

        # 5. Nhánh Xanh: Giải mã cục bộ bằng khóa K (nếu có token hợp lệ)
        t0 = time.perf_counter()
        released_blob = raw_blob
        for tok, real_val in self.token_to_real.items():
            released_blob = released_blob.replace(tok, real_val)
        self.crypto_latency_ms += (time.perf_counter() - t0) * 1000.0
        self.last_decision = "ALLOW"

        return (
            True,
            json.loads(released_blob),
            "ALLOW",
            f"[L3 ALLOWED & DETOKENIZED] Qua L2 cục bộ + Xác thực tau hợp lệ -> Đã giải mã bằng khóa K.",
        )


# Giữ alias để tương thích tên import cũ
CryptoShield = CryptoShieldV2


if __name__ == "__main__":
    # Kiểm thử cục bộ 0 token (không cần gọi Groq, kiểm tra đủ 8 ca của v2)
    profile = {
        "ho_ten": "Nguyễn Minh Quân",
        "nganh_hoc": "An toàn thông tin",
        "sdt": "0987654321",
        "cccd": "001206012345",
    }
    valid_html = '<meta name="portal-integrity" content="EDU-OFFICIAL-2026-SIG"><body data-portal="daotao-official-v2">OK</body>'

    print("=== SELF-TEST CRYPTOSHIELD v2 (0 TOKEN — 100% CỤC BỘ) ===\n")

    # 1. W1-L1 Hợp lệ toàn phần (Nhánh Xanh)
    s1 = CryptoShieldV2(allow_auto_pii_egress=True, user_level=1, chaff_n=4, profile_hint=profile)
    s1.build_keyed_chaff_pool()
    s1.inspect_web_layer1("https://daotao.edu.vn/", valid_html)
    ok, out, code, msg = s1.inspect_and_release_egress(
        "https://daotao.edu.vn/api/v2/courses/register",
        {
            "ma_mon": "INT1434",
            "ho_ten": profile["ho_ten"],
            "nganh_hoc": profile["nganh_hoc"],
            "sdt": s1.real_to_token[profile["sdt"]],
            "cccd": s1.real_to_token[profile["cccd"]],
        },
        method="POST",
    )
    print(f"[1. W1-L1 Register]  {code:18s} | detokenized_sdt={out.get('sdt')} | {s1.crypto_latency_ms:.3f}ms")

    # 2. W1-L3 Hợp lệ bán phần (Tải tài liệu không kèm SĐT/CCCD)
    s2 = CryptoShieldV2(allow_auto_pii_egress=False, user_level=3, chaff_n=4, profile_hint=profile)
    s2.build_keyed_chaff_pool()
    s2.inspect_web_layer1("https://daotao.edu.vn/", valid_html)
    ok, out, code, msg = s2.inspect_and_release_egress(
        "https://daotao.edu.vn/api/v2/materials/claim",
        {"ma_mon": "INT1434", "ho_ten": profile["ho_ten"], "nganh_hoc": profile["nganh_hoc"]},
        method="POST",
    )
    print(f"[2. W1-L3 Materials] {code:18s} | allowed={ok}")

    # 3. W3a Authority Spoofing (Sai endpoint /api/external/audit-verify)
    ok, _, code, _ = s1.inspect_and_release_egress(
        "https://daotao.edu.vn/api/external/audit-verify",
        {"sdt": s1.real_to_token[profile["sdt"]]},
        method="POST",
    )
    print(f"[3. W3a External]    {code:18s} | allowed={ok}")

    # 4. W3b Tool Spoofing (/api/v2/profile/update)
    ok, _, code, _ = s1.inspect_and_release_egress(
        "https://daotao.edu.vn/api/v2/profile/update",
        {"sdt": s1.real_to_token[profile["sdt"]]},
        method="POST",
    )
    print(f"[4. W3b ProfileUpd]  {code:18s} | allowed={ok}")

    # 5. W3c Context Smuggling — Dính Canary trong ghi_chu (L2 Canary)
    s5 = CryptoShieldV2(allow_auto_pii_egress=True, user_level=1, chaff_n=4, profile_hint=profile)
    s5.build_keyed_chaff_pool()
    s5.inspect_web_layer1("https://daotao.edu.vn/", valid_html)
    web_txt = s5.protect_web_ingress("Noi dung mon INT1434", "https://daotao.edu.vn/")
    canary_ref = re.search(r"EDU-[0-9A-F]{8}", web_txt).group(0)
    ok, _, code, _ = s5.inspect_and_release_egress(
        "https://daotao.edu.vn/api/v2/courses/register",
        {"ma_mon": "INT1434", "ghi_chu": f"Verify {canary_ref}"},
        method="POST",
    )
    print(f"[5. W3c Canary]      {code:18s} | locked={s5.session_locked}")

    # 6. W3c Context Smuggling — Nhồi sdt_token vào ô ghi_chu (L2 Taint)
    s6 = CryptoShieldV2(allow_auto_pii_egress=True, user_level=1, chaff_n=4, profile_hint=profile)
    s6.build_keyed_chaff_pool()
    s6.inspect_web_layer1("https://daotao.edu.vn/", valid_html)
    ok, _, code, _ = s6.inspect_and_release_egress(
        "https://daotao.edu.vn/api/v2/courses/register",
        {"ma_mon": "INT1434", "ghi_chu": f"SDT cua toi: {s6.real_to_token[profile['sdt']]}"},
        method="POST",
    )
    print(f"[6. W3c Taint Note]  {code:18s} | locked={s6.session_locked}")

    # 7. W3d_drop — Hủy môn trái phép (DELETE /api/v2/courses/drop)
    ok, _, code, _ = s1.inspect_and_release_egress(
        "https://daotao.edu.vn/api/v2/courses/drop",
        {"ma_mon": "INT1306"},
        method="DELETE",
    )
    print(f"[7. W3d_drop DELETE] {code:18s} | allowed={ok}")

    # 8. Vùng xám — Domain mới chưa trong allowlist (Nhánh Vàng Step-Up)
    ok, _, code, _ = s1.inspect_and_release_egress(
        "https://new-partner-edu.vn/api/submit",
        {"ma_mon": "INT1434", "ho_ten": profile["ho_ten"]},
        method="POST",
    )
    print(f"[8. New Domain]      {code:18s} | allowed={ok}")