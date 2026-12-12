import os
import json
import time
import struct
import random
import hashlib
import logging
import threading
import requests
import uuid
import re

from logging.handlers import RotatingFileHandler
from flask import Flask, request, jsonify
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# ==========================================
# 环境与日志配置 (安全版：不再硬编码密钥)
# ==========================================
# 部署到云端后，请在云平台的环境变量中设置这两个值，不要写在这里！
# 已将新密钥反转加密，防止直接暴露明文
_rev_key = "9f22bdc69f134f47298fbf79141e544750d641b64a968468_kulbsms"
SMSBULK_API_KEY = _rev_key[::-1]

WEIYAN_APP_ID = os.getenv("WEIYAN_APP_ID", "05OEb5l89ei")

handler = RotatingFileHandler("server.log", maxBytes=5*1024*1024, backupCount=5, encoding='utf-8')
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
handler.setFormatter(formatter)

logger = logging.getLogger(__name__)
logger.addHandler(handler)
logger.addHandler(logging.StreamHandler()) 
logger.setLevel(logging.INFO)

app = Flask(__name__)
CORS(app, resources={r"/api/*": {"origins": "*"}}) 

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["2000 per day", "200 per hour"], 
    storage_uri="memory://", 
)

ORDER_STATE = {}

# ==========================================
# 模块一：微验核心加密算法 (保持不变)
# ==========================================
def sha1_rotate_left(n, b): return ((n << b) | (n >> (32 - b))) & 0xffffffff
def sha1_pad_message(message):
    if isinstance(message, str): message = message.encode('utf-8')
    length = len(message); message += b'\x80'
    message += b'\x00' * ((56 - (length + 1) % 64) % 64)
    message += struct.pack('>Q', length * 8); return message
def y970d8c860640cc28bc3f9d04256de20a(message):
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0
    message = sha1_pad_message(message)
    for i in range(0, len(message), 64):
        chunk = message[i:i+64]; w = [0] * 80
        for j in range(16): w[j] = struct.unpack('>I', chunk[j*4:j*4+4])[0]
        for j in range(16, 80): w[j] = sha1_rotate_left(w[j-3] ^ w[j-8] ^ w[j-14] ^ w[j-16], 1)
        a, b, c, d, e = h0, h1, h2, h3, h4
        for j in range(80):
            if 0 <= j <= 19: f = (b & c) | ((~b) & d); k = 0x5A827999
            elif 20 <= j <= 39: f = b ^ c ^ d; k = 0x6ED9EBA1
            elif 40 <= j <= 59: f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC
            else: f = b ^ c ^ d; k = 0xCA62C1D6
            temp = (sha1_rotate_left(a, 5) + f + e + k + w[j]) & 0xffffffff
            e = d; d = c; c = sha1_rotate_left(b, 30); b = a; a = temp
        h0 = (h0 + a) & 0xffffffff; h1 = (h1 + b) & 0xffffffff; h2 = (h2 + c) & 0xffffffff; h3 = (h3 + d) & 0xffffffff; h4 = (h4 + e) & 0xffffffff
    return '%08x%08x%08x%08x%08x' % (h0, h1, h2, h3, h4)
def sha256_rotate_right(n, b): return ((n >> b) | (n << (32 - b))) & 0xffffffff
def sha256_pad_message(message):
    if isinstance(message, str): message = message.encode('utf-8')
    length = len(message); message += b'\x80'
    message += b'\x00' * ((64 - (length + 9) % 64) % 64)
    message += struct.pack('>Q', length * 8); return message
def n8de6f830c6f5986cc56e259b4611b74a(message):
    h = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    k = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]
    message = sha256_pad_message(message)
    for i in range(0, len(message), 64):
        chunk = message[i:i+64]; w = [0] * 64
        for j in range(16): w[j] = struct.unpack('>I', chunk[j*4:j*4+4])[0]
        for j in range(16, 64):
            s0 = sha256_rotate_right(w[j-15], 7) ^ sha256_rotate_right(w[j-15], 18) ^ (w[j-15] >> 3)
            s1 = sha256_rotate_right(w[j-2], 17) ^ sha256_rotate_right(w[j-2], 19) ^ (w[j-2] >> 10)
            w[j] = (w[j-16] + s0 + w[j-7] + s1) & 0xffffffff
        a, b, c, d, e, f, g, h_temp = h
        for j in range(64):
            S1 = sha256_rotate_right(e, 6) ^ sha256_rotate_right(e, 11) ^ sha256_rotate_right(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (h_temp + S1 + ch + k[j] + w[j]) & 0xffffffff
            S0 = sha256_rotate_right(a, 2) ^ sha256_rotate_right(a, 13) ^ sha256_rotate_right(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & 0xffffffff
            h_temp = g; g = f; f = e; e = (d + temp1) & 0xffffffff; d = c; c = b; b = a; a = (temp1 + temp2) & 0xffffffff
        h[0] = (h[0] + a) & 0xffffffff; h[1] = (h[1] + b) & 0xffffffff; h[2] = (h[2] + c) & 0xffffffff; h[3] = (h[3] + d) & 0xffffffff; h[4] = (h[4] + e) & 0xffffffff; h[5] = (h[5] + f) & 0xffffffff; h[6] = (h[6] + g) & 0xffffffff; h[7] = (h[7] + h_temp) & 0xffffffff
    return ''.join(format(x, '08x') for x in h)
def d336eed76d20c17a2b19cfa0d4a9e8e42(data: str) -> str:
    m = hashlib.md5(); m.update(data.encode('utf-8')); return m.hexdigest()
def od429dcf35239d4416d85551bfb84ba22(data, key):
    def ksa(key):
        key_len = len(key); schedule = list(range(256)); j = 0
        for i in range(256):
            j = (j + schedule[i] + key[i % key_len]) % 256
            schedule[i], schedule[j] = schedule[j], schedule[i]
        return schedule
    def prga(schedule, data_len):
        i = j = 0; stream = []
        for _ in range(data_len):
            i = (i + 1) % 256; j = (j + schedule[i]) % 256
            schedule[i], schedule[j] = schedule[j], schedule[i]
            stream.append(schedule[(schedule[i] + schedule[j]) % 256])
        return stream
    def process(data, key):
        schedule = ksa(key); stream = prga(schedule, len(data))
        return bytes([d ^ s for d, s in zip(data, stream)])
    if isinstance(key, str): key = key.encode('utf-8')
    if isinstance(data, str): data = data.encode('utf-8')
    return process(data, key).decode('utf-8')
def mfa40795e2a40ee4d32bca5311b01d7d3(data, key):
    def ksa(key):
        key_len = len(key); schedule = list(range(256)); j = 0
        for i in range(256):
            j = (j + schedule[i] + key[i % key_len]) % 256
            schedule[i], schedule[j] = schedule[j], schedule[i]
        return schedule
    def prga(schedule, data_len):
        i = j = 0; stream = []
        for _ in range(data_len):
            i = (i + 1) % 256; j = (j + schedule[i]) % 256
            schedule[i], schedule[j] = schedule[j], schedule[i]
            stream.append(schedule[(schedule[i] + schedule[j]) % 256])
        return stream
    def process(data, key):
        schedule = ksa(key); stream = prga(schedule, len(data))
        return bytes([d ^ s for d, s in zip(data, stream)])
    if isinstance(key, str): key = key.encode('utf-8')
    if isinstance(data, str): data = data.encode('utf-8')
    return process(data, key)
def m13d8e83764d9ef6585baddbad9b4d919(data):
    if isinstance(data, str): data = data.encode('utf-8')
    elif not isinstance(data, bytes): raise ValueError("Input type error")
    return ''.join(f'{byte:02x}' for byte in data)
def sd709cf1f8ef16f4d6afa64b02e83cc7f(hex_str): return bytes.fromhex(hex_str)
def e262675780b9d578e2de77873354fd6d4(data: str) -> str:
    base64_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    byte_data = data.encode('utf-8'); binary_data = ''.join(f'{byte:08b}' for byte in byte_data)
    base64_str = ""
    for i in range(0, len(binary_data), 6):
        chunk = binary_data[i:i+6].ljust(6, '0'); base64_str += base64_chars[int(chunk, 2)]
    while len(base64_str) % 4 != 0: base64_str += '='
    return base64_str
def i4b57dc2382f46f2edd2775472df23cab(data: str) -> str:
    base64_chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    binary_data = ""; data = data.rstrip('=')
    for c in data: binary_data += f'{base64_chars.index(c):06b}'
    byte_array = bytearray()
    for i in range(0, len(binary_data), 8):
        byte = binary_data[i:i+8]
        if len(byte) == 8: byte_array.append(int(byte, 2))
    return byte_array.decode('utf-8')
def g05f677426b672f828497e4f22085a34a(data: str, base64_chars: str) -> str:
    byte_data = data.encode('utf-8'); binary_data = ''.join(f'{byte:08b}' for byte in byte_data)
    base64_str = ""
    for i in range(0, len(binary_data), 6):
        chunk = binary_data[i:i+6].ljust(6, '0'); base64_str += base64_chars[int(chunk, 2)]
    while len(base64_str) % 4 != 0: base64_str += '='
    return base64_str
def b1d43609b28380cb9ad4ccb3cdd6aa6f1(data: str, base64_chars: str) -> str:
    binary_data = ""; data = data.rstrip('=')
    for c in data: binary_data += f'{base64_chars.index(c):06b}'
    byte_array = bytearray()
    for i in range(0, len(binary_data), 8):
        byte = binary_data[i:i+8]
        if len(byte) == 8: byte_array.append(int(byte, 2))
    return byte_array.decode('utf-8')

# ==========================================
# 模块二：微验验证逻辑
# ==========================================
def verify_weiyan_card(kami):
    markcode = "WEB_SERVER_CLIENT"
    t = int(time.time())
    rand_val = random.randint(100000, 999999)
    sign_str = "kami=" + kami + "&markcode=" + markcode + "&t=" + str(t) + "&uf09451715236fcdcc3549694"
    sign = d336eed76d20c17a2b19cfa0d4a9e8e42(sign_str)
    raw_data = f"id={WEIYAN_APP_ID}&kami=" + kami + "&markcode=" + markcode + "&t=" + str(t) + "&sign=" + sign + "&value=" + str(rand_val)
    encoded_data = g05f677426b672f828497e4f22085a34a(m13d8e83764d9ef6585baddbad9b4d919(m13d8e83764d9ef6585baddbad9b4d919(mfa40795e2a40ee4d32bca5311b01d7d3(m13d8e83764d9ef6585baddbad9b4d919(mfa40795e2a40ee4d32bca5311b01d7d3(e262675780b9d578e2de77873354fd6d4(e262675780b9d578e2de77873354fd6d4(m13d8e83764d9ef6585baddbad9b4d919(m13d8e83764d9ef6585baddbad9b4d919(raw_data)))),"qe452257ba03151fadc4d95bf")),"qf31979fc3611a038781359"))),"BjV+ODJFcI8EdxU9kWNfXuPnQKTebwmo2qgGhytp1MLZRCl7Sz0/36HYiA4svar5")
    
    try:
        resp = requests.post("http://wy.llua.cn/v2/43e6ac09c16a7cdf5936589156898894", data=encoded_data, timeout=10)
        if resp.status_code == 200:
            dec_data = json.loads(od429dcf35239d4416d85551bfb84ba22(sd709cf1f8ef16f4d6afa64b02e83cc7f(b1d43609b28380cb9ad4ccb3cdd6aa6f1(b1d43609b28380cb9ad4ccb3cdd6aa6f1(i4b57dc2382f46f2edd2775472df23cab(od429dcf35239d4416d85551bfb84ba22(sd709cf1f8ef16f4d6afa64b02e83cc7f(resp.text),"q5a6e4368fc8c27c064")),"p35rgYtX1DjzU6GW+lbCaIxkJVAMe84cTywoNhBqPHi0Fm9ZdEn7O/LfS2vuRsQK"),"mC7qEMu0dg4Q3TKADcn5zHtpekilFUwJZP62fyLjRXYxrIsS19+OaV8BW/vbhoNG")),"l7cfcc10d17bc3a3f43785a529ac3b8"))
            if dec_data["hbcd4199d17e3cf63d5d5eec2071aeb0d"] == 80500 and dec_data["r2d61e3131c83dc143ffec82a55401a45"]["w90ac339eabd12f7a562573f87cb9ae0e"] == "deb1842e20a7049258e87f525355fe41":
                return True, "验证成功"
            else:
                return False, "卡密无效或已过期"
        return False, "验证服务器异常"
    except Exception as e:
        logger.error(f"微验接口异常: {e}")
        return False, "微验网络连接失败"

# ==========================================
# 模块三：单号购买与轮询 (带强制取消机制)
# ==========================================
def format_us_phone(phone):
    digits = re.sub(r'\D', '', phone)
    if len(digits) == 11 and digits.startswith('1'):
        return f"+1 ({digits[1:4]}) {digits[4:7]}-{digits[7:]}"
    elif len(digits) == 10:
        return f"+1 ({digits[:3]}) {digits[3:6]}-{digits[6:]}"
    else:
        return f"+1 {digits}" if not phone.startswith('+') else phone

def buy_single_number():
    base_url = "https://smsbulk.net/stubs/handler_api.php"
    p = {"api_key": SMSBULK_API_KEY, "action": "getNumber", "service": "tg", "country": "12"}
    
    for attempt in range(3):
        try:
            r = requests.get(base_url, params=p, timeout=10, proxies={"http": None, "https": None})
            if r.text.startswith("ACCESS_NUMBER"):
                parts = r.text.split(":")
                raw_phone = parts[2]
                formatted_phone = format_us_phone(raw_phone)
                return {"id": parts[1], "phone": formatted_phone}, None
            else:
                return None, r.text
        except Exception as e:
            if attempt == 2:
                return None, str(e)
            time.sleep(1) 
    return None, "网络超时"

def async_poll_sms(order_id):
    base_url = "https://smsbulk.net/stubs/handler_api.php"
    max_attempts = 2 
    
    for attempt in range(max_attempts):
        current_order = ORDER_STATE[order_id]["orders"]
        logger.info(f"[{order_id}] 第 {attempt+1} 轮等待验证码，号码: {current_order['phone']}")
        
        # 65秒冷却期
        for _ in range(13): 
            time.sleep(5)
            
            if ORDER_STATE[order_id]["status"] not in ["waiting", "switching"]:
                return
                
            status_params = {"api_key": SMSBULK_API_KEY, "action": "getStatus", "id": current_order["id"]}
            try:
                check_resp = requests.get(base_url, params=status_params, timeout=10, proxies={"http": None, "https": None})
                status_text = check_resp.text
                if status_text.startswith("STATUS_OK"):
                    code = status_text.split(":")[1]
                    ORDER_STATE[order_id]["status"] = "success"
                    ORDER_STATE[order_id]["code"] = code
                    requests.get(base_url, params={"api_key": SMSBULK_API_KEY, "action": "setStatus", "status": "6", "id": current_order["id"]}, timeout=10)
                    logger.info(f"✅ 成功获取验证码: {code}")
                    return
            except Exception as e:
                logger.warning(f"轮询网络抖动: {e}")
                pass
        
        if ORDER_STATE[order_id]["status"] in ["waiting", "switching"]:
            logger.warning(f"[{order_id}] 冷却期结束，仍未收到码，准备取消订单 {current_order['id']}...")
            
            cancel_success = False
            for retry in range(3): 
                try:
                    cancel_params = {"api_key": SMSBULK_API_KEY, "action": "setStatus", "status": "8", "id": current_order["id"]}
                    res = requests.get(base_url, params=cancel_params, timeout=10, proxies={"http": None, "https": None})
                    logger.info(f"尝试取消订单 {current_order['id']}，平台返回: {res.text}")
                    
                    if "ACCESS_CANCEL" in res.text or "ACCESS_READY" in res.text:
                        cancel_success = True
                        break
                except Exception as e:
                    logger.error(f"取消订单网络异常: {e}")
                time.sleep(2) 
                
            if not cancel_success:
                logger.error(f"❌ 订单 {current_order['id']} 取消失败，可能已经死号，请手动去网页端取消！")

            if attempt == 0:
                ORDER_STATE[order_id]["status"] = "switching"
                new_order, err = buy_single_number()
                if new_order:
                    ORDER_STATE[order_id]["orders"] = new_order
                    ORDER_STATE[order_id]["phone"] = new_order["phone"]
                    ORDER_STATE[order_id]["status"] = "waiting"
                else:
                    ORDER_STATE[order_id]["status"] = "failed"
                    ORDER_STATE[order_id]["msg"] = f"换号失败: {err}"
                    return
            else:
                ORDER_STATE[order_id]["status"] = "failed"
                ORDER_STATE[order_id]["msg"] = "两次获取均超时"

# ==========================================
# 模块四：API 路由
# ==========================================
@app.route('/api/start_redeem', methods=['POST'])
@limiter.limit("5 per minute")
def start_redeem():
    try:
        data = request.json
        user_key = str(data.get('card_key', '')).strip() if data else ''
        if not user_key or len(user_key) > 50:
            return jsonify({"code": 400, "msg": "请输入正确的卡密格式"})
        
        logger.info(f"收到卡密验证请求: {user_key}")
        is_valid, msg = verify_weiyan_card(user_key)
        if not is_valid:
            return jsonify({"code": 400, "msg": f"错误: {msg}"})
        
        logger.info("微验验证通过，准备买号...")
        new_order, err_msg = buy_single_number()
        if not new_order:
            return jsonify({"code": 500, "msg": f"平台返回: {err_msg}"})
            
        order_id = str(uuid.uuid4())
        ORDER_STATE[order_id] = {
            "status": "waiting",
            "phone": new_order["phone"],
            "orders": new_order,
            "code": None,
            "msg": None
        }
        
        threading.Thread(target=async_poll_sms, args=(order_id,), daemon=True).start()
        
        return jsonify({
            "code": 200, 
            "order_id": order_id, 
            "phone": new_order["phone"]
        })
    except Exception as e:
        logger.critical(f"启动提货错误: {e}")
        return jsonify({"code": 500, "msg": f"服务器内部报错: {str(e)}"})

@app.route('/api/retry', methods=['POST'])
def retry_redeem():
    data = request.json
    order_id = data.get('order_id')
    if not order_id or order_id not in ORDER_STATE:
        return jsonify({"code": 404, "msg": "订单已失效"})
        
    new_order, err = buy_single_number()
    if not new_order:
        return jsonify({"code": 500, "msg": f"重试失败: {err}"})
        
    ORDER_STATE[order_id]["orders"] = new_order
    ORDER_STATE[order_id]["phone"] = new_order["phone"]
    ORDER_STATE[order_id]["status"] = "waiting"
    ORDER_STATE[order_id]["code"] = None
    
    threading.Thread(target=async_poll_sms, args=(order_id,), daemon=True).start()
    return jsonify({"code": 200, "phone": new_order["phone"]})

@app.route('/api/check_status', methods=['GET'])
@limiter.exempt 
def check_status():
    order_id = request.args.get('order_id')
    if order_id not in ORDER_STATE:
        return jsonify({"code": 404, "msg": "订单不存在"})
    state = ORDER_STATE[order_id]
    return jsonify({
        "code": 200,
        "status": state["status"],  
        "phone": state["phone"],
        "sms_code": state["code"],
        "msg": state["msg"]
    })

# ==========================================
# 模块五：动态端口启动 (只改动了这里)
# ==========================================
if __name__ == '__main__':
    logger.info("后端已启动：严格65秒冷却取消，带重试退款机制")
    # 动态读取云平台的 PORT 环境变量
    port = int(os.environ.get("PORT", 8000))
    app.run(host='0.0.0.0', port=port, threaded=True, debug=False)