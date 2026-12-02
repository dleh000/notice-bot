#!/usr/bin/env python3

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
)
BOARD_API = (
    "https://apis.naver.com/cafe-web/cafe-boardlist-api/v1/cafes/"
    "{cafe_id}/menus/{menu_id}/articles?page=1&pageSize={size}&sortBy=TIME"
)
ARTICLE_URL = "https://cafe.naver.com/f-e/cafes/{cafe_id}/articles/{article_id}"

STATE_FILE = Path(os.environ.get("STATE_FILE", "state/naver-cafe.json"))
EMBED_COLOR = 0x03C75A  # 네이버 그린
MAX_EMBEDS = 10  # Discord 메시지당 임베드 최대 개수
PAGE_SIZE = 30
DEFAULT_MAX_POSTS = 3  # 한 번에 알릴 최대 건수 (최근 것부터)
IS_GITHUB_ACTIONS = os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
ALLOWED_DISCORD_HOSTS = {
    "discord.com",
    "discordapp.com",
    "ptb.discord.com",
    "canary.discord.com",
}

_SECRETS: list[str] = []


def register_secret(value: str, *, min_len: int = 1) -> None:
    """로그 출력 시 가릴 민감 값을 등록하고, GitHub Actions 에서는 마스킹한다."""
    secret = value.strip()
    if len(secret) < min_len:
        return
    if secret not in _SECRETS:
        _SECRETS.append(secret)
    if IS_GITHUB_ACTIONS and "\r" not in secret and "\n" not in secret:
        print(f"::add-mask::{secret}", flush=True)


def clean(text: str) -> str:
    """로그에 시크릿(웹훅 URL 등)이 찍히지 않도록 가린다."""
    for secret in _SECRETS:
        if secret:
            text = text.replace(secret, "***")
    return text


def sanitize_command_value(text: str) -> str:
    """워크플로우 커맨드(::warning::, ::error::)에 개행이 주입되지 않도록 치환한다."""
    return clean(text).replace("\r", " ").replace("\n", " ")


def log(message: str) -> None:
    print(clean(message), flush=True)


def warn(message: str) -> None:
    print(f"::warning::{sanitize_command_value(message)}", flush=True)


def fail(message: str, code: int = 1) -> None:
    print(f"::error::{sanitize_command_value(message)}", file=sys.stderr, flush=True)
    raise SystemExit(code)


# --------------------------------------------------------------------------- #
# 설정
# --------------------------------------------------------------------------- #
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="네이버 카페 새 글을 Discord로 알림")
    parser.add_argument("--dry-run", action="store_true", help="전송 대신 payload 출력")
    parser.add_argument("--preview", action="store_true", help="최신 글만 확인하고 종료")
    parser.add_argument("--seed", action="store_true", help="기준점만 현재 최신 글로 저장")
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help=f"한 번에 보낼 최대 건수 (0=무제한, 기본 {DEFAULT_MAX_POSTS})",
    )
    return parser.parse_args()


def load_targets() -> list[dict]:
    raw = os.environ.get("NAVER_TARGETS", "").strip()

    if raw:
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            fail(f"NAVER_TARGETS 가 올바른 JSON 이 아닙니다: {exc}")
    else:
        # 간단 설정: 카페 하나 + 쉼표로 구분한 게시판 ID 목록
        cafe_id = os.environ.get("NAVER_CAFE_ID", "").strip()
        menu_ids = os.environ.get("NAVER_MENU_IDS", "").strip()
        if not (cafe_id and menu_ids):
            fail("NAVER_TARGETS 또는 NAVER_CAFE_ID + NAVER_MENU_IDS 를 설정하세요.")
        parsed = [
            {"cafeId": cafe_id, "menuId": menu_id.strip(), "label": f"게시판 {menu_id.strip()}"}
            for menu_id in menu_ids.split(",")
            if menu_id.strip()
        ]

    if isinstance(parsed, dict):
        parsed = [parsed]
    if not isinstance(parsed, list) or not parsed:
        fail("NAVER_TARGETS 는 대상 1개 이상의 배열이어야 합니다.")

    targets: list[dict] = []
    for index, item in enumerate(parsed):
        if not isinstance(item, dict):
            fail(f"NAVER_TARGETS[{index}] 가 객체가 아닙니다.")
        cafe_id = str(item.get("cafeId") or "").strip()
        menu_id = str(item.get("menuId") or "").strip()
        if not (cafe_id.isdigit() and menu_id.isdigit()):
            fail(f"NAVER_TARGETS[{index}] 의 cafeId/menuId 는 숫자여야 합니다.")
        targets.append(
            {
                "cafeId": cafe_id,
                "menuId": menu_id,
                "label": str(item.get("label") or f"{cafe_id}/{menu_id}").strip(),
            }
        )
    return targets


def validate_webhook_url(webhook: str) -> None:
    """Discord 웹훅 URL 형식을 검증한다."""
    parsed = urlparse(webhook)
    if (
        parsed.scheme != "https"
        or parsed.hostname not in ALLOWED_DISCORD_HOSTS
        or not parsed.path.startswith("/api/webhooks/")
    ):
        fail("DISCORD_WEBHOOK_URL 형식이 올바르지 않습니다. (https://discord.com/api/webhooks/...)")


def target_key(target: dict) -> str:
    """state 파일에 저장할 키. 카페/게시판 ID 가 드러나지 않도록 해시로 만든다."""
    raw = f"{target['cafeId']}:{target['menuId']}".encode("utf-8")
    salt = os.environ.get("STATE_SALT", "").strip()
    if salt:
        return hmac.new(salt.encode("utf-8"), raw, hashlib.sha256).hexdigest()[:16]
    return hashlib.sha256(raw).hexdigest()[:16]


def to_int(value) -> int | None:
    """API/상태 파일 값이 문자열이어도 안전하게 정수로 변환한다."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# 상태 저장
# --------------------------------------------------------------------------- #
def load_state() -> dict:
    if not STATE_FILE.exists():
        return {}
    try:
        data = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        fail(f"상태 파일이 손상되었습니다: {STATE_FILE} (삭제하면 자동으로 다시 만들어집니다)")
    if not isinstance(data, dict):
        fail(f"상태 파일 형식이 올바르지 않습니다: {STATE_FILE}")
    return data


def save_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    STATE_FILE.write_text(
        json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


# --------------------------------------------------------------------------- #
# 네이버
# --------------------------------------------------------------------------- #
def fetch_articles(target: dict) -> list[dict]:
    url = BOARD_API.format(
        cafe_id=target["cafeId"], menu_id=target["menuId"], size=PAGE_SIZE
    )
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Referer": "https://cafe.naver.com/",
            "Accept": "application/json",
        },
    )

    payload = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                payload = json.loads(response.read().decode("utf-8"))
            break
        except urllib.error.HTTPError as exc:
            if exc.code in (429, 500, 502, 503, 504) and attempt < 2:
                time.sleep(2 ** attempt)
                continue
            hint = ""
            if exc.code in (401, 403):
                hint = " (비회원에게 공개된 게시판인지 확인하세요)"
            raise RuntimeError(f"네이버 응답 {exc.code}{hint}") from None
        except urllib.error.URLError as exc:
            if attempt < 2:
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError(f"네이버 연결 실패: {exc.reason}") from None

    if not isinstance(payload, dict):
        raise RuntimeError("네이버 응답 형식이 예상과 다릅니다")

    result = payload.get("result")
    raw_items = result.get("articleList") if isinstance(result, dict) else None
    raw_items = raw_items or []

    articles: list[dict] = []
    for entry in raw_items:
        if not isinstance(entry, dict) or entry.get("type") != "ARTICLE":
            continue
        item = entry.get("item")
        if not isinstance(item, dict) or item.get("blindArticle"):
            continue
        article_id = to_int(item.get("articleId"))
        if article_id is None or article_id <= 0:
            continue
        item["articleId"] = article_id  # 문자열로 내려와도 int 로 정규화
        articles.append(item)

    articles.sort(key=lambda item: item["articleId"])
    return articles


# --------------------------------------------------------------------------- #
# Discord
# --------------------------------------------------------------------------- #
def post_discord(webhook: str, payload: dict) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    for attempt in range(4):
        request = urllib.request.Request(
            webhook,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
        )
        try:
            with urllib.request.urlopen(request, timeout=20):
                return
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", "replace")[:300]
            if exc.code == 429:
                wait = 1.0
                try:
                    wait = float(json.loads(detail).get("retry_after", 1))
                except (json.JSONDecodeError, TypeError, ValueError):
                    pass
                wait = min(max(wait, 0.0), 30.0)
                time.sleep(wait + 0.5)
                continue
            if 500 <= exc.code < 600 and attempt < 3:
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError(f"Discord 응답 {exc.code}: {detail}") from None
        except urllib.error.URLError as exc:
            if attempt < 3:
                time.sleep(2 ** attempt)
                continue
            raise RuntimeError(f"Discord 연결 실패: {exc.reason}") from None

    raise RuntimeError("Discord 전송 재시도 횟수를 초과했습니다")


def footer_text(target: dict, article: dict) -> str:
    parts: list[str] = []
    if target.get("label"):
        parts.append(str(target["label"]))
    if article.get("headName"):
        parts.append(str(article["headName"]))
    if article.get("readCount") is not None:
        parts.append(f"조회 {article['readCount']}")
    if article.get("commentCount"):
        parts.append(f"댓글 {article['commentCount']}")
    # 임베드 10개 합계 6000자 제한을 넘지 않도록 footer 는 짧게 유지한다.
    return " · ".join(parts)[:200]


def to_embed(target: dict, article: dict) -> dict:
    subject = article.get("subject")
    title = str(subject).strip() if subject is not None else ""

    embed: dict = {
        "title": (title or "(제목 없음)")[:256],
        "url": ARTICLE_URL.format(
            cafe_id=target["cafeId"], article_id=article["articleId"]
        ),
        "color": EMBED_COLOR,
    }

    footer = footer_text(target, article)
    if footer:
        embed["footer"] = {"text": footer}

    writer_info = article.get("writerInfo")
    if isinstance(writer_info, dict):
        writer = str(writer_info.get("nickName") or "").strip()
        if writer:
            embed["author"] = {"name": writer[:256]}

    timestamp = article.get("writeDateTimestamp")
    if isinstance(timestamp, (int, float)) and timestamp > 0:
        try:
            embed["timestamp"] = datetime.fromtimestamp(
                timestamp / 1000, tz=timezone.utc
            ).isoformat()
        except (OverflowError, OSError, ValueError):
            pass  # 범위를 벗어난 값은 timestamp 없이 보낸다

    # Discord 는 유효하지 않은 썸네일 URL 이 있으면 메시지 전체를 400 으로 거절한다.
    image = article.get("representImage")
    if isinstance(image, str) and image.startswith(("http://", "https://")):
        embed["thumbnail"] = {"url": image}

    return embed


def build_message(embeds: list[dict]) -> dict:
    return {
        "username": "카페 공지",
        "allowed_mentions": {"parse": []},  # 제목에 @everyone 이 있어도 멘션되지 않게
        "embeds": embeds,
    }


def chunks(items: list, size: int):
    for start in range(0, len(items), size):
        yield items[start : start + size]


# --------------------------------------------------------------------------- #
# 메인
# --------------------------------------------------------------------------- #
def preview(targets: list[dict]) -> None:
    for target in targets:
        try:
            articles = fetch_articles(target)
        except RuntimeError as exc:
            warn(f"{target['label']}: {exc}")
            continue
        if not articles:
            warn(f"{target['label']}: 게시글을 찾지 못했습니다. (menuId 확인)")
            continue
        log(f"\n[{target['label']}] 최신 {min(3, len(articles))}건")
        for article in articles[-3:][::-1]:
            date = ""
            ts = article.get("writeDateTimestamp")
            if isinstance(ts, (int, float)) and ts > 0:
                try:
                    date = datetime.fromtimestamp(
                        ts / 1000, tz=timezone.utc
                    ).strftime("%Y-%m-%d %H:%M")
                except (OverflowError, OSError, ValueError):
                    pass
            log(f"  {article['articleId']}  {date}  {article.get('subject')}")


def run(args: argparse.Namespace, targets: list[dict], webhook: str) -> int:
    state = load_state()
    fresh: list[tuple[dict, dict]] = []
    seeded: list[str] = []
    failed: list[str] = []

    for idx, target in enumerate(targets):
        key = target_key(target)
        display_name = f"대상 #{idx + 1}" if IS_GITHUB_ACTIONS else target["label"]
        try:
            articles = fetch_articles(target)
        except RuntimeError as exc:
            failed.append(f"{display_name}: {exc}")
            continue

        if not articles:
            failed.append(f"{display_name}: 게시글을 찾지 못했습니다. (menuId 확인)")
            continue

        newest = articles[-1]["articleId"]

        # 첫 실행이거나 새로 추가한 게시판은 기준점만 저장하고 알림을 보내지 않는다.
        if args.seed or key not in state:
            state[key] = newest
            seeded.append(key)
            continue

        last = to_int(state.get(key))
        if last is None:
            # 손상된 상태 값은 알림 폭탄을 막기 위해 기준점만 다시 저장한다.
            state[key] = newest
            seeded.append(key)
            continue

        fresh.extend(
            (target, article)
            for article in articles
            if article["articleId"] > last
        )

    # 오래된 글부터 정렬한 뒤 중복을 제거하고, 최근 N건만 남긴다 (기본 3건, 0이면 무제한).
    fresh.sort(
        key=lambda pair: (
            pair[1].get("writeDateTimestamp") or 0,
            pair[1]["articleId"],
        )
    )

    # 같은 글을 여러 게시판에서 감시해도 한 번만 보낸다.
    # marker -> 감시 중인 게시판 key 목록 (상태를 함께 전진시키기 위해 필요)
    marker_keys: dict[tuple[str, int], set[str]] = {}
    seen: set[tuple[str, int]] = set()
    unique: list[tuple[dict, dict]] = []
    for target, article in fresh:
        marker = (target["cafeId"], article["articleId"])
        marker_keys.setdefault(marker, set()).add(target_key(target))
        if marker in seen:
            continue
        seen.add(marker)
        unique.append((target, article))

    limit = args.limit
    if limit is None:
        limit = to_int(os.environ.get("MAX_POSTS"))
        if limit is None:
            limit = DEFAULT_MAX_POSTS
    limit = max(0, limit)
    if limit and len(unique) > limit:
        unique = unique[-limit:]

    if args.dry_run:
        if not unique:
            log("새 공지 없음 (dry-run)")
        for batch in chunks(unique, MAX_EMBEDS):
            payload = build_message([to_embed(t, a) for t, a in batch])
            log(json.dumps(payload, ensure_ascii=False, indent=2))
    elif unique:
        if not webhook:
            fail("DISCORD_WEBHOOK_URL 이 없습니다. 저장소 Secret 을 확인하세요.")

        for batch in chunks(unique, MAX_EMBEDS):
            post_discord(webhook, build_message([to_embed(t, a) for t, a in batch]))
            log(f"{len(batch)}건 전송")

            # 배치 하나가 성공할 때마다 상태를 저장한다.
            # 뒤 배치가 실패해도 이미 보낸 글은 다음 실행에서 다시 전송되지 않는다.
            for target, article in batch:
                marker = (target["cafeId"], article["articleId"])
                for key in marker_keys.get(marker, {target_key(target)}):
                    current = to_int(state.get(key)) or 0
                    state[key] = max(current, article["articleId"])
            save_state(state)
    else:
        log("새 공지 없음")

    if seeded:
        log(
            f"기준점 저장: {len(seeded)}개 게시판 "
            "(첫 실행/신규 게시판은 기존 글을 알리지 않습니다)"
        )

    if not args.dry_run:
        save_state(state)

    if failed:
        for message in failed:
            warn(message)
        if len(failed) == len(targets):
            return 1

    return 0


def main() -> int:
    args = parse_args()

    webhook = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    if webhook:
        register_secret(webhook)
        validate_webhook_url(webhook)

    register_secret(os.environ.get("STATE_SALT", ""))

    targets = load_targets()
    for target in targets:
        register_secret(target["cafeId"], min_len=5)
        if IS_GITHUB_ACTIONS:
            register_secret(target["label"], min_len=2)

    if args.preview:
        preview(targets)
        return 0

    if not webhook and not (args.dry_run or args.seed):
        fail("DISCORD_WEBHOOK_URL 이 없습니다. 저장소 Secret 을 확인하세요.")

    try:
        return run(args, targets, webhook)
    except RuntimeError as exc:
        fail(str(exc))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
