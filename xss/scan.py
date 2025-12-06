#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
XSS 자동화 스캔 스크립트
- 타겟 URL 지정 가능
- 엔드포인트 자동 수집
- 이전 스캔 결과 재사용
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from xss.xss_scanner import XSSScanner
from xss.xss_endpoint_discovery import EndpointDiscovery
from xss.xss_session_manager import SessionManager
from report.json_reporter import JSONReporter
from report.html_reporter import HTMLReporter
import time
import argparse
import json
from urllib.parse import urlparse, urlunparse


def load_previous_endpoints(target_url, report_path="reports/report.json"):
    """이전 스캔 결과에서 엔드포인트 재사용"""
    endpoints = []
    
    if not os.path.exists(report_path):
        return endpoints
    
    try:
        with open(report_path, 'r', encoding='utf-8') as f:
            prev_data = json.load(f)
            if not isinstance(prev_data, list) or len(prev_data) == 0:
                return endpoints
            
            seen = set()
            target_parsed = urlparse(target_url)
            
            for vuln in prev_data:
                if vuln.get('type') != 'XSS':
                    continue
                    
                ep_url = vuln.get('endpoint', '')
                if ep_url:
                    ep_parsed = urlparse(ep_url)
                    if ep_parsed.hostname == target_parsed.hostname:
                        new_ep = urlunparse((
                            target_parsed.scheme,
                            target_parsed.netloc,
                            ep_parsed.path,
                            ep_parsed.params,
                            ep_parsed.query,
                            ep_parsed.fragment
                        ))
                        if new_ep not in seen:
                            seen.add(new_ep)
                            endpoints.append({
                                "url": new_ep,
                                "params": [vuln.get('param', 'content')],
                                "method": "POST" if "/preview" in new_ep.lower() or "/create" in new_ep.lower() else "GET"
                            })
            
            if endpoints:
                print(f"[INFO] 이전 스캔 결과에서 {len(endpoints)}개 XSS 엔드포인트 재사용")
    except Exception as e:
        print(f"[WARN] 이전 보고서 읽기 실패: {e}")
    
    return endpoints


def discover_endpoints(target_url, max_endpoints=20):
    """엔드포인트 자동 탐지"""
    print(f"\n[DISCOVERY] {target_url} 엔드포인트 자동 탐지 중...")
    
    endpoints = []
    
    # 1. 이전 스캔 결과에서 재사용
    prev_endpoints = load_previous_endpoints(target_url)
    endpoints.extend(prev_endpoints)
    
    # 2. 기본 XSS 취약 엔드포인트 (백엔드 API 우선)
    default_endpoints = [
        # 백엔드 API (POST - JSON body)
        {"url": target_url + "/api/board/preview", "params": ["content", "title"], "method": "POST"},
        {"url": target_url + "/api/board", "params": ["content", "title"], "method": "POST"},
        # 백엔드 API (GET)
        {"url": target_url + "/api/board", "params": ["search", "keyword"], "method": "GET"},
        {"url": target_url + "/api/students/search", "params": ["q", "search", "name"], "method": "GET"},
        # 프론트엔드 (GET)
        {"url": target_url + "/board", "params": ["content", "title", "search", "keyword"], "method": "GET"},
        {"url": target_url + "/search", "params": ["q", "query"], "method": "GET"},
    ]
    
    seen_urls = {ep["url"] for ep in endpoints}
    for ep in default_endpoints:
        if ep["url"] not in seen_urls:
            endpoints.append(ep)
            seen_urls.add(ep["url"])
    
    # 3. 자동 탐지
    try:
        discovery = EndpointDiscovery(target_url)
        discovery.timeout = 3
        discovered = discovery.discover()
        
        if discovered:
            for discovered_ep in discovered:
                if len(endpoints) >= max_endpoints:
                    break
                if discovered_ep["url"] not in seen_urls:
                    # POST 엔드포인트 자동 감지
                    method = "POST" if any(kw in discovered_ep["url"].lower() for kw in ['/preview', '/create', '/update', '/post']) else "GET"
                    endpoints.append({
                        "url": discovered_ep["url"],
                        "params": discovered_ep.get("params", ["content", "q", "search"]),
                        "method": method
                    })
                    seen_urls.add(discovered_ep["url"])
            
            print(f"[INFO] 자동 탐지로 추가 엔드포인트 발견")
    except Exception as e:
        print(f"[WARN] 엔드포인트 자동 탐지 실패: {e}")
    
    return endpoints


def setup_session(session_cookie=None, no_session=False, target_url="http://192.168.100.85:8080", username="ehdgk", password="ehdgk"):
    """세션 설정 - 자동 로그인 지원"""
    if no_session:
        return None
    session_manager = SessionManager()
    
    if session_cookie:
        # 수동으로 세션 쿠키 지정
        session_manager.session.cookies.set('session', session_cookie, path='/')
        session_manager.logged_in = True
        session_manager.last_login_time = time.time()
        print("[SUCCESS] 세션 쿠키 설정 완료")
    elif target_url:
        # 자동 로그인 시도
        # 일반적인 로그인 엔드포인트 목록
        login_urls = [
            target_url + "/api/auth/login",
            target_url + "/api/login",
            target_url + "/login",
            target_url + "/auth/login"
        ]
        
        login_success = False
        for login_url in login_urls:
            try:
                session_manager.login_url = login_url
                session_manager.username = username
                session_manager.password = password
                session_manager.login()
                
                if session_manager.logged_in:
                    login_success = True
                    print(f"[SUCCESS] 자동 로그인 성공: {login_url}")
                    # 세션 쿠키 추출
                    session_cookie_value = session_manager.session.cookies.get('session', '')
                    if session_cookie_value:
                        print(f"[INFO] 세션 쿠키 자동 추출 완료")
                    break
            except Exception as e:
                continue
    
    return session_manager


def main():
    parser = argparse.ArgumentParser(description="XSS 자동화 스캔 스크립트")
    parser.add_argument("--url", type=str, required=True, help="타겟 URL (필수)")
    parser.add_argument("--endpoints", type=str, nargs="+", help="수동으로 지정할 엔드포인트 (선택)")
    parser.add_argument("--params", type=str, nargs="+", help="수동으로 지정할 파라미터 (선택)")
    parser.add_argument("--session", type=str, help="세션 쿠키 (선택)")
    parser.add_argument("--no-session", action="store_true", help="세션 쿠키 사용 안 함")
    parser.add_argument("--quick", action="store_true", default=True, help="빠른 모드 (기본값: True)")
    parser.add_argument("--full", action="store_true", help="전체 페이로드 모드")
    parser.add_argument("--max-endpoints", type=int, default=20, help="최대 엔드포인트 수 (기본값: 20)")
    args = parser.parse_args()
    
    target_url = args.url.rstrip('/')
    
    print("=" * 70)
    print("XSS (Cross-Site Scripting) 자동화 스캔")
    print(f"타겟: {target_url}")
    print("=" * 70)
    
    # 세션 설정
    session_manager = setup_session(args.session if args.session else None, args.no_session)
    
    # 엔드포인트 구성
    endpoints = []
    
    if args.endpoints and args.params:
        # 수동 지정
        for ep, param_str in zip(args.endpoints, args.params):
            url = target_url + ep if not ep.startswith('http') else ep
            params = param_str.split(',')
            method = "POST" if "/preview" in ep.lower() or "/create" in ep.lower() else "GET"
            endpoints.append({
                "url": url,
                "params": params,
                "method": method
            })
        print(f"[INFO] 수동 지정된 엔드포인트: {len(endpoints)}개")
    else:
        # 자동 수집
        endpoints = discover_endpoints(target_url, max_endpoints=args.max_endpoints)
    
    if not endpoints:
        print("[ERROR] 스캔할 엔드포인트가 없습니다.")
        return
    
    print(f"\n[INFO] 총 {len(endpoints)}개 엔드포인트 스캔 예정:")
    for i, ep in enumerate(endpoints[:10], 1):
        print(f"  [{i}] {ep['url']} (파라미터: {', '.join(ep['params'])}, {ep['method']})")
    if len(endpoints) > 10:
        print(f"  ... 외 {len(endpoints) - 10}개")
    
    # XSS 스캔 실행
    quick_mode = not args.full
    print(f"\n[SCAN] XSS 스캔 시작 (모드: {'빠른' if quick_mode else '전체'})...")
    
    scanner = XSSScanner(session_manager=session_manager, quick_mode=quick_mode)
    vulnerabilities = scanner.scan(endpoints)
    
    # 결과 출력
    print("\n" + "=" * 70)
    print("스캔 결과")
    print("=" * 70)
    
    if vulnerabilities:
        print(f"\n[!] {len(vulnerabilities)}개의 XSS 취약점 발견!")
        for i, vuln in enumerate(vulnerabilities[:10], 1):
            print(f"\n  [{i}] {vuln['type']} - {vuln['severity']}")
            print(f"      엔드포인트: {vuln['endpoint']}")
            print(f"      파라미터: {vuln['param']}")
            print(f"      페이로드: {vuln['payload'][:50]}...")
            if 'causes' in vuln:
                print(f"      원인:")
                for cause in vuln['causes']:
                    print(f"        - {cause}")
    else:
        print("\n[INFO] 발견된 XSS 취약점이 없습니다.")
    
    # 보고서 생성
    print("\n[REPORT] 보고서 생성 중...")
    json_file = JSONReporter().generate(vulnerabilities, scan_type="xss")
    html_file = HTMLReporter().generate(vulnerabilities, scan_type="xss")
    print(f"[INFO] 보고서 생성 완료: {os.path.basename(json_file)}, {os.path.basename(html_file)}")
    
    print("\n" + "=" * 70)


if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    main()

