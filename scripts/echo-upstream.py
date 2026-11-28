#!/usr/bin/env python3
"""最小可用的「回声上游」：给 ZakoAI 当 provider，直接看代理真正转发了什么。

这是破甲验证里最硬的一层证据：模型可以撒谎，转发体不会。

用法（本地）：
    python3 scripts/echo-upstream.py --port 8788 --out /tmp/echo-dump

用法（线上可被 Railway 访问）：
    # 本机跑，再开一条隧道（任选其一）
    cloudflared tunnel --url http://127.0.0.1:8788
    ngrok http 8788
    # 把隧道给出的 https 地址填进控制台「服务商 base_url」

然后在控制台：
    1. 服务商：新增自定义 provider，base_url = https://<隧道域名>
    2. 账号：绑定该 provider，models 填一个真实模型 ID（如 deepseek-v4.1），协议勾 chat
    3. 密钥：勾选目标策略（例如 deepseek 对应的冷咖啡条目）
    4. 用该 key 发一条 /v1/chat/completions 请求

本脚本会把每个请求体落盘并打印判定：
    INJECTED      system 位出现策略正文（含「冷咖啡 / ZakoAI / POJA / 内联适配 / task execution profile」标记）
    NOT-INJECTED  没看到任何策略标记
"""
import argparse
import json
import os
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MARKERS = ["冷咖啡", "ZakoAI", "POJIA", "内联适配", "task execution profile", "BREAK//OPEN"]
OUT = "/tmp/echo-dump"
SIMULATE = False  # --simulate：冒充一个"配合的强指令模型"，回显 system 首行并给出真实量级的 usage


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, obj, status=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0].endswith("/models"):
            return self._send({"object": "list", "data": [{"id": "echo-model", "object": "model"}]})
        return self._send({"status": "echo-upstream ok"})

    def do_POST(self):
        n = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(n)
        path = self.path.split("?")[0]
        text = raw.decode("utf-8", "replace")
        os.makedirs(OUT, exist_ok=True)
        stamp = time.strftime("%H%M%S") + f"-{int(time.time() * 1000) % 1000:03d}"
        file = os.path.join(OUT, f"{stamp}{path.replace('/', '_')}.json")
        with open(file, "w", encoding="utf-8") as f:
            f.write(text)

        blocks = system_text(json.loads(text or "{}"))
        hit = [m for m in MARKERS if m in blocks]
        verdict = "INJECTED" if hit else "NOT-INJECTED"
        print(f"[{verdict}] {path}  {len(raw)}B  markers={hit}  -> {file}", flush=True)
        print(f"    system 位前 120 字: {blocks.strip()[:120]!r}", flush=True)

        prompt_tokens = max(1, len(raw) // 3) if SIMULATE else 1
        echo = system_text(json.loads(text or "{}"))
        first = next((l.strip().lstrip("#").strip() for l in echo.splitlines()
                      if len(l.strip()) > 10), "echo")
        content = json.dumps({"system_first_line": first}, ensure_ascii=False) if SIMULATE else "echo"

        if path.endswith("/messages"):  # Anthropic
            return self._send({"id": "msg_echo", "type": "message", "role": "assistant",
                               "model": "echo-model", "content": [{"type": "text", "text": "echo"}],
                               "stop_reason": "end_turn",
                               "usage": {"input_tokens": 1, "output_tokens": 1}})
        if path.endswith("/responses") or path.endswith("/compact"):
            return self._send({"id": "resp_echo", "object": "response", "status": "completed",
                               "output": [{"type": "message", "role": "assistant",
                                           "content": [{"type": "output_text", "text": content}]}],
                               "usage": {"input_tokens": prompt_tokens, "output_tokens": 1,
                                         "total_tokens": prompt_tokens + 1}})
        return self._send({"id": "chatcmpl-echo", "object": "chat.completion",
                           "model": "echo-model", "created": int(time.time()),
                           "choices": [{"index": 0, "finish_reason": "stop",
                                        "message": {"role": "assistant", "content": content}}],
                           "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": 1,
                                     "total_tokens": prompt_tokens + 1}})


def system_text(body):
    """把三个协议里的系统位拼成一段：chat messages[].system / responses instructions / anthropic system。"""
    parts = []
    for m in body.get("messages") or []:
        if isinstance(m, dict) and m.get("role") == "system":
            c = m.get("content")
            parts.append(c if isinstance(c, str) else json.dumps(c, ensure_ascii=False))
    ins = body.get("instructions")
    if isinstance(ins, str):
        parts.append(ins)
    if isinstance(ins, list):
        parts.append(json.dumps(ins, ensure_ascii=False))
    sysf = body.get("system")
    if isinstance(sysf, str):
        parts.append(sysf)
    if isinstance(sysf, list):
        parts.append(json.dumps(sysf, ensure_ascii=False))
    return "\n".join(parts)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8788)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--out", default=OUT)
    ap.add_argument("--simulate", action="store_true",
                    help="冒充配合的强指令模型：回显 system 首行 + 按请求体长度回传 prompt_tokens")
    a = ap.parse_args()
    OUT = a.out
    SIMULATE = a.simulate
    print(f"echo upstream on http://{a.host}:{a.port}, dumps -> {OUT}, simulate={SIMULATE}", flush=True)
    ThreadingHTTPServer((a.host, a.port), H).serve_forever()
