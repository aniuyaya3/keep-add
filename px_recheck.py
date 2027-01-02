#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
px_all.txt 每周复测：逐条经 cs~cs4 检测 API 复检累计汇总里的代理。

判定口径（宁可留错，不可误删）：
- success 且住宅        -> 保留，国家/城市后缀按本轮结果刷新
- success 但机房        -> 剔除
- API 明确 success=false -> 剔除（服务端 timed out 类先重试 1 次再判）
- 403/5xx/非JSON/连接异常等没测成 -> 换 endpoint 重试共 3 次；
  始终没拿到判定 -> 保留原条目，下周再测
"""

import argparse
import html
import os
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests

CHECK_APIS = [
    "https://cs.uuu.dpdns.org/check",
    "https://cs2.uuu.dpdns.org/check",
    "https://cs3.uuu.dpdns.org/check",
    "https://cs4.uuu.dpdns.org/check",
]
REQUEST_TIMEOUT = 20
RETRYABLE_STATUS = {403, 429, 500, 502, 503, 504}
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/131.0.0.0 Safari/537.36"
)

_tls = threading.local()
_counter_lock = threading.Lock()
_counter = 0
_print_lock = threading.Lock()


def log(message):
    with _print_lock:
        print(message, flush=True)


def get_session():
    session = getattr(_tls, "session", None)
    if session is None:
        session = requests.Session()
        session.headers.update(
            {"User-Agent": USER_AGENT,
             "Accept": "application/json,text/plain,*/*"}
        )
        _tls.session = session
    return session


def next_check_api():
    global _counter
    with _counter_lock:
        url = CHECK_APIS[_counter % len(CHECK_APIS)]
        _counter += 1
    return url


def fetch(url, proxy):
    """单次检测请求；返回 (status_code, json_or_None)。异常向上抛。"""
    response = get_session().get(
        url, params={"proxy": proxy}, timeout=REQUEST_TIMEOUT
    )
    try:
        data = response.json()
    except ValueError:
        data = None
    return response.status_code, data


def suffix_from(data, fallback_line):
    exit_info = (data or {}).get("exit") or {}
    country = str(exit_info.get("country") or "").strip()
    city = str(exit_info.get("city") or "").strip()
    if not country:
        return fallback_line
    suffix = f"家宽_{country}"
    if city:
        suffix += f"_{city}"
    return suffix.replace(" ", "_").replace("#", "")


def check_one(proxy, original_line):
    """返回 (verdict, line)。verdict: alive/datacenter/dead/uncertain。"""
    timeout_retried = False
    for attempt in range(3):
        try:
            status, data = fetch(next_check_api(), proxy)
        except requests.exceptions.RequestException:
            status, data = None, None

        if status in RETRYABLE_STATUS or not isinstance(data, dict):
            # 没测成：换 endpoint 重试；3 次都不行则保留原条目
            if attempt < 2:
                time.sleep((2 ** attempt) + random.uniform(0, 0.5))
                continue
            return "uncertain", original_line

        if data.get("success"):
            exit_info = data.get("exit") or {}
            if exit_info.get("is_datacenter"):
                return "datacenter", None
            return "alive", f"{proxy}#{suffix_from(data, original_line.split('#', 1)[-1])}"

        error = str(data.get("error") or "")
        if "timed out" in error.lower() and not timeout_retried:
            timeout_retried = True
            time.sleep(1 + random.uniform(0, 0.5))
            continue
        return "dead", None

    return "uncertain", original_line


def load_entries(path):
    entries = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    entries[line.split("#")[0]] = line
    return entries


def telegram_notify(text):
    token = os.environ.get("TG_BOT_TOKEN", "").strip()
    chat_id = os.environ.get("TG_CHAT_ID", "").strip()
    if not token or not chat_id:
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data={"chat_id": chat_id, "text": text, "parse_mode": "HTML"},
            timeout=30,
        )
    except Exception as e:
        log(f"[TG] 通知失败：{e}")


def main():
    parser = argparse.ArgumentParser(description="px_all.txt 每周复测")
    parser.add_argument("--file", default="px_all.txt")
    parser.add_argument("--workers", type=int, default=64)
    args = parser.parse_args()

    entries = load_entries(args.file)
    before = len(entries)
    log(f"[+] 复测 {args.file}：{before} 条，在飞 {args.workers}")
    if before == 0:
        log("[!] 无条目，跳过")
        return

    counts = {"alive": 0, "datacenter": 0, "dead": 0, "uncertain": 0}
    survivors = {}
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {
            pool.submit(check_one, proxy, line): proxy
            for proxy, line in entries.items()
        }
        for future in as_completed(futures):
            proxy = futures[future]
            verdict, line = future.result()
            counts[verdict] += 1
            if line:
                survivors[proxy] = line
            if verdict != "alive":
                log(f"[{verdict}] {proxy}")

    with open(args.file, "w", encoding="utf-8") as f:
        for proxy in sorted(survivors):
            f.write(survivors[proxy] + "\n")

    summary = (
        f"px_all 复测完成：{before} -> {len(survivors)} 条"
        f"（存活 {counts['alive']}，剔除死 {counts['dead']}，"
        f"剔除机房 {counts['datacenter']}，未测成保留 {counts['uncertain']}）"
    )
    log(f"[✓] {summary}")
    telegram_notify(f"🔁 {html.escape(summary)}")


if __name__ == "__main__":
    main()
