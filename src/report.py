"""报告组装：把各来源的零散数据合成一份可人工核对的 MusicBrainz 提交资料。

这是**编排层**：它自己几乎不做 HTTP，而是调用各客户端并决定「谁的数据更可信」。
拆出来的意义在于它是 app.py 里最大的一块（1600+ 行），但和 HTTP 服务器毫无关系 ——
build_report / build_song_report 是纯函数式入口（给定输入 → 报告 dict），
测试可以直接调，不必起服务。

几条贯穿全文件的取舍：

  * **并行只在互相独立的地方做**。一次查询会扇出 30~50 个出网请求，串行等就是
    白等；但凡有先后依赖的（比如「先拿到 MB release 才知道要查哪些 recording」）
    绝不并行，宁可慢也不引入不确定顺序。
  * **来源冲突不自动裁决**。多个来源给出不同厂牌/日期时，报告把差异列出来交给
    人工判断（source_comparison / manual_review），而不是挑一个「看起来对的」——
    这个工具的定位是准备资料，不是替人做决定。
  * **失败要能被看见**。source_errors / source_warnings 逐条记录哪个来源失败、
    为什么；iTunes 那种「静默返回 0 结果」的限流尤其要落到 api_notes 里，
    否则用户会把「上游限流」误判成「这张专辑查不到」。

build_report 开头会清零 CACHE_STATS —— 报告里「本次有 N 个命中缓存」统计的
必须是**这一次**查询，长跑服务不清零会把历史累计算进去，那句话就成了假数据。
"""
from __future__ import annotations

import re
import time
from collections import Counter
from html import unescape as html_unescape
from typing import Any
from urllib.parse import quote, urljoin, urlparse

# 上游模块（拆分前这些是 app.py 里的同级定义）
from net import CACHE_STATS, FetchError, cache_hit_note, fetch_json, fetch_text, merge_cache_stats, run_parallel
from deezer import (
    DEEZER_BASE,
    barcode_is_plausible,
    deezer_album,
    deezer_album_by_upc,
    deezer_available_countries,
    deezer_error,
    deezer_track,
    extract_deezer_track_id,
)
from musicbrainz import (
    MAX_WORK_RELS_TRACKS,
    barcode_from_artwork,
    extract_mbids,
    language_script,
    mb_artist_candidates,
    mb_duplicate_releases,
    mb_query_escape,
    mb_release_group_candidates,
    mb_request,
    mb_reverse_release_ids,
    mb_search_artist,
    mb_search_recording,
    mb_work_rels_for_recording,
    multi_credit_name,
    normalize_mb_release,
)
from soundcharts import SOUNDCHARTS_PLATFORMS, sonovault_track_search, soundcharts_song_by_platform_id
from values import (
    TITLE_SUFFIX_RE,
    clean_value,
    first,
    format_duration,
    iso_date,
    normalize_mb_url,
    title_is_related,
    title_match_key,
)
from itunes import (
    WAF_FLAKY_SITES,
    collect_apple_credits,
    extract_apple_country,
    extract_apple_id,
    extract_apple_song_id,
    itunes_album_by_id,
    itunes_album_from_song,
    itunes_artist_albums,
    normalize_itunes,
)
from parsers import catalog_from_url, extract_deezer_id, source_page_summary
from spotify import (
    extract_spotify_id,
    extract_spotify_track_id,
    spotify_album,
    spotify_related_rows,
    spotify_search,
    spotify_track,
)
from sites import site_info


def detect_song_url(url: str) -> dict[str, str]:
    """识别「单曲链接」并给出平台标识；专辑 / 播放列表 / 其他页面返回 {}。

    单曲报告（build_song_report）与专辑报告的信息几乎不重叠，各平台 track
    链接都应路由到单曲报告。平台返回值：apple / spotify / deezer。
    """
    if "apple.com" in urlparse(url or "").netloc.lower():
        apple_song = extract_apple_song_id(url)
        if apple_song and not extract_apple_id(url):
            return {"source": "apple", "track_id": apple_song}
        return {}
    spotify_id = extract_spotify_track_id(url)
    if spotify_id:
        return {"source": "spotify", "track_id": spotify_id}
    deezer_id = extract_deezer_track_id(url)
    if deezer_id:
        return {"source": "deezer", "track_id": deezer_id}
    return {}




def parse_mora_search_results(page: str) -> list[dict[str, str]]:
    """解析 mora 专辑搜索页：每条结果一个 article.search_album 块。

    块内有 package 链接、search_album_packageTitle 标题、search_albumArtist 艺人。
    同一张常同时出现普通版与 _HD（ハイレゾ）版两个 package，去重只按 URL，
    选哪个由调用方按标题/艺人匹配后决定（优先 FLAC 版）。format 取块内格式标注
    （FLAC ハイレゾ / FLAC ロスレス / ミュージック=AAC）。
    """
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for block in re.findall(r'<article class="search_album".*?</article>', page or "", re.S):
        href = re.search(r'href="(https://mora\.jp/package/[^"]+)"', block)
        if not href:
            continue
        url = html_unescape(href.group(1)).strip()
        if url in seen:
            continue
        seen.add(url)
        title_match = re.search(r'search_album_packageTitle">(.*?)</span>', block, re.S)
        artist_match = re.search(r'search_albumArtist">(.*?)</div>', block, re.S)

        def _text(match: re.Match[str] | None) -> str:
            if not match:
                return ""
            return clean_value(html_unescape(re.sub(r"<[^>]+>", " ", match.group(1))))
        block_text = clean_value(html_unescape(re.sub(r"<[^>]+>", " ", block)))
        format_match = re.search(r"FLAC\s*(?:ハイレゾ|ロスレス)?|ミュージック|AAC", block_text)
        results.append({"url": url, "title": _text(title_match), "artist": _text(artist_match),
                        "format": re.sub(r"\s+", " ", format_match.group(0)).strip() if format_match else ""})
    return results


def parse_harmony_release_links(page: str) -> dict[str, list[str]]:
    """从 Harmony 发行查询页提取 TIDAL / Qobuz 专辑链接（去重保序）。"""
    links: dict[str, list[str]] = {"tidal": [], "qobuz": []}
    patterns = {
        "tidal": r"https://tidal\.com/album/\d+",
        "qobuz": r"https://(?:www|play)\.qobuz\.com/(?:[a-z]{2}-[a-z]{2}/)?album/[^\"'<>\s]+",
    }
    for site, pattern in patterns.items():
        for url in re.findall(pattern, page or ""):
            url = html_unescape(url).rstrip("/")
            if url not in links[site]:
                links[site].append(url)
    return links


def discover_platform_links(
    artist: str,
    title: str,
    upc: str = "",
    skip_sites: set[str] | None = None,
    warnings: list[dict[str, str]] | None = None,
) -> list[dict[str, str]]:
    """MusicBrainz 和输入页面都没给链接时，用免鉴权的公开检索 API 直接定位专辑页（Apple 按条码、Deezer 按标题）。

    MusicBrainz 里的发行录了 External links 就轮不到这里；这些链接是「候选」，来源标注里会写清楚需人工核对。
    """
    found: list[dict[str, str]] = []
    skip = {site.casefold() for site in (skip_sites or set())}
    if upc and "apple music" not in skip:
        try:
            data = fetch_json(f"https://itunes.apple.com/lookup?upc={quote(upc)}&entity=album")
        except FetchError as exc:
            data = {}
            if warnings is not None:
                warnings.append({"source": "External links", "warning": f"按条码 {upc} 自动检索 Apple Music 链接失败：{exc}"})
        for item in data.get("results") or []:
            if isinstance(item, dict) and item.get("wrapperType") == "collection" and first(item.get("collectionViewUrl")):
                found.append({"url": normalize_mb_url(urljoin("https://music.apple.com", first(item.get("collectionViewUrl")))), "source": f"自动发现：iTunes 按条码 {upc}（需核对）"})
                break
    # Deezer 的 album: 结构化查询不可用，用文本检索再按标题 + 艺人筛，避免拿到同名错项
    term = search_query_text(" ".join(item for item in [artist, title] if item))
    if term and artist.strip() and title.strip() and "deezer" not in skip:
        try:
            data = fetch_json(f"{DEEZER_BASE}/search/album?q={quote(term)}&limit=5")
        except FetchError as exc:
            data = {}
            if warnings is not None:
                warnings.append({"source": "External links", "warning": f"Deezer 标题检索失败，未能自动发现 Deezer 链接：{exc}"})
        # Deezer 的失败是「200 + error 体」，不检查的话会静默当成「没有匹配结果」
        problem = deezer_error(data)
        if problem and warnings is not None:
            warnings.append({"source": "External links", "warning": f"Deezer 标题检索未返回结果（{problem}），未能自动发现 Deezer 链接"})
        row = next(
            (
                item for item in data.get("data") or []
                if isinstance(item, dict)
                and first(item.get("link"))
                and title_is_related(item.get("title"), title)
                and artist.casefold().replace(" ", "") in first((item.get("artist") or {}).get("name")).casefold().replace(" ", "")
            ),
            {},
        )
        if row:
            found.append({"url": first(row.get("link")), "source": "自动发现：Deezer 标题检索（需核对）"})
    # mora 没有公开 API，只能抓站内专辑搜索页。之前这里只给了手动搜索链接，
    # 导致日区发行明明在 mora 上架、报告里却没有 mora 链接。按标题搜、
    # 再用艺人 + 标题双重匹配筛，避免拿到同名错项；条码在 mora 搜不到
    # （mora 用自己的 JAN/品番，与 Apple UPC 不是同一个号），不要拿条码搜。
    if term and artist.strip() and title.strip() and "mora" not in skip:
        artist_key = title_match_key(artist)
        queries = list(dict.fromkeys([search_query_text(title), term]))
        for query in queries:
            if not query:
                continue
            try:
                page = fetch_text(f"https://mora.jp/search/album?keyWord={quote(query)}")
            except FetchError as exc:
                if warnings is not None:
                    warnings.append({"source": "External links", "warning": f"mora 标题检索失败，未能自动发现 mora 链接：{exc}"})
                break
            candidates = [
                item for item in parse_mora_search_results(page)
                if title_is_related(item.get("title"), title)
                and artist_key
                and (artist_key in title_match_key(item.get("artist")) or title_match_key(item.get("artist")) in artist_key)
            ]
            if not candidates:
                continue
            # 精确标题优先；多格式并存时优先 FLAC（ハイレゾ > ロスレス），
            # 不要选 AAC/ミュージック版——MB 建库要的是无损版链接
            def _format_rank(item: dict[str, str]) -> int:
                fmt = item.get("format", "")
                if "ハイレゾ" in fmt:
                    return 0
                if "FLAC" in fmt:
                    return 1
                if item["url"].rstrip("/").endswith("_HD"):
                    return 2
                return 3
            candidates.sort(key=lambda item: (
                title_match_key(item.get("title")) != title_match_key(title),
                _format_rank(item),
            ))
            chosen = candidates[0]
            fmt_label = chosen.get("format") or ("FLAC ハイレゾ" if chosen["url"].rstrip("/").endswith("_HD") else "")
            found.append({"url": chosen["url"],
                          "source": f"自动发现：mora 标题检索（{fmt_label}，需核对）" if fmt_label else "自动发现：mora 标题检索（需核对）"})
            break
    # TIDAL / Qobuz 直连搜索页与公开 API 都被机器人拦截（实测 tidal.com/search、
    # qobuz.com/search 均 403，api.tidal.com 需登录、Qobuz api.json Akamai 403），
    # 改走 Harmony（为 MB 建库做的公开查询服务）按条码 GTIN 检索两站；
    # 无条码时兜底抓两站搜索页按标题 slug 匹配（被拦则落 warning）。
    wanted = [site for site in ("tidal", "qobuz") if site not in skip]
    if wanted and upc:
        params = "&".join(f"{site}=" for site in wanted)
        try:
            page = fetch_text(f"https://harmony.pulsewidth.org.uk/release?gtin={quote(upc)}&{params}&region=JP,US,GB,DE")
        except FetchError as exc:
            page = ""
            if warnings is not None:
                warnings.append({"source": "External links", "warning": f"Harmony 按条码 {upc} 检索 TIDAL/Qobuz 链接失败：{exc}"})
        if page:
            page_title = re.search(r"<title>(.*?)</title>", page, re.S)
            page_title_key = title_match_key(html_unescape(page_title.group(1))) if page_title else ""
            if title.strip() and title_match_key(title) not in page_title_key:
                if warnings is not None:
                    warnings.append({"source": "External links", "warning": f"Harmony 按条码 {upc} 查到的发行与标题不符，未采用其 TIDAL/Qobuz 链接"})
            else:
                links = parse_harmony_release_links(page)
                for site in wanted:
                    if links[site]:
                        found.append({"url": links[site][0],
                                      "source": f"自动发现：Harmony 按条码 {upc} 检索 {site.upper() if site == 'tidal' else 'Qobuz'}（需核对）"})
    elif wanted and term and artist.strip() and title.strip():
        search_pages = {
            "tidal": f"https://tidal.com/search/albums?q={quote(term)}",
            "qobuz": f"https://www.qobuz.com/us-en/search?q={quote(term)}",
        }
        title_slug = re.sub(r"[^a-z0-9]+", "-", title.casefold()).strip("-")
        for site in wanted:
            try:
                page = fetch_text(search_pages[site])
            except FetchError as exc:
                if warnings is not None:
                    warnings.append({"source": "External links", "warning": f"{site.upper() if site == 'tidal' else 'Qobuz'} 标题检索失败，未能自动发现链接：{exc}"})
                continue
            for url in parse_harmony_release_links(page)[site]:
                if title_slug and title_slug in url.casefold():
                    found.append({"url": url, "source": f"自动发现：{site.upper() if site == 'tidal' else 'Qobuz'} 标题检索（需核对）"})
                    break
    return found




PLATFORM_SEARCH_URLS: list[tuple[str, str]] = [
    ("Apple Music", "https://music.apple.com/search?term={query}"),
    ("Spotify", "https://open.spotify.com/search/{query}"),
    # Deezer 的搜索页路径形式才是对的：/search/{q} 可用，/search?q= 会 404。
    # 注意它的 Edgecast WAF 会**间歇性**返回 Access Denied（连续访问后触发，过一阵自己恢复），
    # 所以这个链接偶尔会看到报错页 —— 不是地址写错了，刷新或稍后再试即可。
    ("Deezer", "https://www.deezer.com/search/{query}"),
    # Qobuz 的 /search?q= 已废弃（直接 404），现行入口带区域前缀 /us-en/
    ("Qobuz", "https://www.qobuz.com/us-en/search?q={query}"),
    ("TIDAL", "https://tidal.com/search?q={query}"),
    ("YouTube Music", "https://music.youtube.com/search?q={query}"),
    ("Amazon Music", "https://music.amazon.com/search/{query}"),
    ("Bandcamp", "https://bandcamp.com/search?q={query}"),
    ("OTOTOY", "https://ototoy.jp/find/?q={query}"),
    ("mora", "https://mora.jp/search/top?keyWord={query}"),
    ("recochoku", "https://recochoku.jp/search/?keyword={query}"),
    # KKBOX 整站（首页 / 排行榜 / 搜索）都挂在人机校验后面，搜索页地址本身是对的；
    # 换 URL 解决不了，只能等它放行或人工过关。
    ("KKBOX", "https://www.kkbox.com/tw/tc/search?q={query}"),
    ("NetEase Cloud Music", "https://music.163.com/#/search/m/?s={query}"),
    ("QQ Music", "https://y.qq.com/n/ryqq/search?w={query}"),
]



def platform_search_links(query: str, existing: list[dict[str, str]]) -> list[dict[str, str]]:
    if not query:
        return []
    present = {first(item.get("site")).casefold() for item in existing}
    links: list[dict[str, str]] = []
    for site, template in PLATFORM_SEARCH_URLS:
        if site.casefold() in present:
            continue
        links.append({"name": site, "url": template.format(query=quote(search_query_text(query)))})
    return links




def platform_search_notes(links: list[dict[str, str]]) -> list[str]:
    """给会被 WAF 拦的站点补一句说明，避免点开看到 Access Denied 以为是链接错了。"""
    return [item["name"] for item in links if item.get("name") in WAF_FLAKY_SITES]




def build_external_links(source_urls: list[str], mb_data: dict[str, Any], spotify_data: dict[str, Any], deezer_data: dict[str, Any] | None = None, discovered: list[dict[str, str]] | None = None) -> list[dict[str, str]]:
    links: list[dict[str, str]] = []
    seen: set[str] = set()

    def add(url: str, source: str, relationship: str = "") -> None:
        url = first(url).strip()
        if not url:
            return
        key = normalize_mb_url(url).casefold() or url.casefold()
        if key in seen:
            return
        seen.add(key)
        site, guessed = site_info(url)
        links.append({
            "url": url,
            "site": site or urlparse(url).netloc,
            "relationship": relationship or guessed or "streaming",
            "source": source,
        })

    # MB 已有条目的外部链接只作匹配参考，严禁回填到报告 / 一键填报种子。
    for url in source_urls:
        add(url, "输入链接")
    if first(spotify_data.get("url")):
        add(spotify_data["url"], "Spotify")
    if first((deezer_data or {}).get("url")):
        add(deezer_data["url"], "Deezer")
    # 自动发现的链接只在前面这些来源完全没提供该平台时才补
    present = {site_info(item["url"])[0] or urlparse(item["url"]).netloc for item in links}
    for item in discovered or []:
        site, _ = site_info(item.get("url", ""))
        if site and site in present:
            continue
        add(item.get("url", ""), item.get("source", "自动发现"))
    return links




def add_derived_external_links(links: list[dict[str, str]], apple_id: str, apple_country: str, source_urls: list[str], apple_url: str = "") -> list[dict[str, str]]:
    if not apple_id and not apple_url:
        return links
    existing = {normalize_mb_url(item.get("url", "")).casefold() for item in links}
    for url in source_urls:
        if apple_id and apple_id in url and normalize_mb_url(url).casefold() in existing:
            return links
    if apple_url and "music.apple.com" in apple_url and normalize_mb_url(apple_url).casefold() not in existing:
        links.append({"url": apple_url, "site": "Apple Music", "relationship": "purchase for download", "source": "Apple/iTunes 查询结果"})
        return links
    if not apple_id:
        return links
    country = apple_country or "us"
    derived = f"https://music.apple.com/{country}/album/{apple_id}"
    if normalize_mb_url(derived).casefold() in existing:
        return links
    links.append({"url": derived, "site": "Apple Music", "relationship": "purchase for download", "source": "按专辑 ID 生成"})
    return links




def imprint_from_copyright(text: str) -> str:
    # Apple 的 ℗ 行常写成「A Virgin Music release; ℗ 2026 UNIVERSAL MUSIC LLC」，其中前半段就是厂牌
    match = re.match(r"\s*A\s+(.+?)\s+release\b", first(text), re.I)
    if match:
        candidate = match.group(1).strip(" 　,;")
        return candidate if 1 < len(candidate) < 60 else ""
    return ""




def search_query_text(text: str) -> str:
    # 只清掉会破坏查询或被 WAF 拦的符号，保留撇号/连字符等艺人名常见字符
    cleaned = re.sub(r'[?!*#&%+=<>()\[\]{}|\\/^~`"]', " ", text or "")
    return re.sub(r"\s+", " ", cleaned).strip()




def build_work_relations(tracks: list[dict[str, Any]], apple_credits: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """逐轨查询 MusicBrainz 的 work relationships，并合并 Apple 页面 Credits，产出报告区块数据。

    用途是给「新建/核对 Work 与 Recording 关系」人工操作当参考：
      - apple_credits：Apple Music 页面 Credits（作曲/作词/制作/表演），**不依赖 MB**，
        即使 MB 尚无该发行也照常给出 —— 这正是建一个「MB 里还不存在的 work」时需要的资料；
      - MB 查询：仅当本发行匹配到 MB 且曲目有 recording_mbid 时执行，展示现有关联供核对。

    只查询、绝不提交：MusicBrainz 的编辑必须登录账号由人工完成。查失败不阻塞报告。
    """
    apple_credits = apple_credits or []
    recorded = [track for track in tracks if track.get("recording_mbid")]
    if not recorded:
        if apple_credits:
            return {
                "status": "credits_only",
                "notice": "MB 尚无此曲目的 recording（或本发行未匹配到 MusicBrainz），无法查现有关联；已从 Apple Music 页面抓到 Credits，可直接作为新建 Work / Recording 时挂 relationship 的依据。",
                "items": [], "query_count": 0, "failed": 0, "limited": 0,
                "work_count": 0, "relation_count": 0,
                "apple_credits": apple_credits,
                "markdown": work_relations_markdown([], apple_credits),
            }
        return {
            "status": "skipped",
            "notice": "没有可查询的 recording：本发行未匹配到 MusicBrainz，且 Apple 页面也没有抓到该曲目的 Credits。先建好 Release / 补贴歌曲页链接后再来。",
            "items": [], "query_count": 0, "failed": 0, "limited": 0,
            "work_count": 0, "relation_count": 0, "apple_credits": [],
            "markdown": "",
        }
    items: list[dict[str, Any]] = []
    queried = 0
    failed = 0
    limited = 0
    for track in recorded:
        if queried >= MAX_WORK_RELS_TRACKS:
            limited += 1
            continue
        queried += 1
        entry = {
            "track": first(track.get("title")),
            "recording_mbid": track.get("recording_mbid"),
            "recording_url": f"https://musicbrainz.org/recording/{track.get('recording_mbid')}",
            "works": [],
            "recording_relations": [],
            "error": "",
        }
        try:
            result = mb_work_rels_for_recording(track["recording_mbid"])
        except FetchError as exc:
            entry["error"] = str(exc)
            failed += 1
            items.append(entry)
            continue
        entry["works"] = result["works"]
        entry["recording_relations"] = result["recording_relations"]
        items.append(entry)
    work_count = sum(len(item["works"]) for item in items)
    relation_count = sum(len(item["works"]) + len(item["recording_relations"]) for item in items)
    parts = []
    if items:
        parts.append(f"已查询 {len(items)} 首曲目的 recording，找到 {work_count} 个 work、{relation_count} 条关系")
    if failed:
        parts.append(f"{failed} 首查询失败")
    if limited:
        parts.append(f"{limited} 首超出查询预算（单次最多 {MAX_WORK_RELS_TRACKS} 首），请在 MusicBrainz 页面人工确认")
    status = "ok" if items and not failed and not limited else ("partial" if items else "failed")
    return {
        "status": status,
        "notice": ("；".join(parts) or "没有查到任何 work 关系。") + ("。另有 Apple Music 页面 Credits 一并列出，供交叉核对。" if apple_credits else ""),
        "items": items,
        "query_count": queried,
        "failed": failed,
        "limited": limited,
        "work_count": work_count,
        "relation_count": relation_count,
        "apple_credits": apple_credits,
        "markdown": work_relations_markdown(items, apple_credits),
    }




def work_relations_markdown(items: list[dict[str, Any]], apple_credits: list[dict[str, Any]] | None = None) -> str:
    """把 Apple Credits + MB 现有关联转成可复制进编辑说明的 Markdown。"""
    lines: list[str] = []
    for credit in apple_credits or []:
        lines.append(f"### {credit.get('track') or '(歌曲)'} — Apple Music Credits（来源 {credit.get('source_url') or ''}）")
        for group in credit.get("groups") or []:
            lines.append(f"- **{group.get('title') or group.get('id')}**")
            for item in group.get("items") or []:
                roles = "、".join(item.get("roles") or [])
                lines.append(f"  - {item.get('name')}" + (f"（{roles}）" if roles else ""))
        lines.append("")
    for item in items:
        lines.append(f"### {item.get('track') or '(无标题)'} — recording `{item.get('recording_mbid') or ''}`")
        if item.get("error"):
            lines.append(f"- 查询失败：{item['error']}")
            continue
        for rel in item.get("recording_relations") or []:
            mbid = f" ({rel.get('artist_mbid')})" if rel.get("artist_mbid") else ""
            lines.append(f"- (recording) {rel.get('type') or '?'}: {rel.get('artist') or ''}{mbid}")
        for work in item.get("works") or []:
            suffix = f" [{work.get('iswc')}]" if work.get("iswc") else ""
            lines.append(f"- Work: {work.get('title') or '(无标题 work)'} ({work.get('type') or '类型未确认'}){suffix} `{work.get('mbid') or ''}`")
            for rel in work.get("relations") or []:
                attr = f"（{', '.join(rel.get('attributes') or [])}）" if rel.get("attributes") else ""
                mbid = f" ({rel.get('artist_mbid')})" if rel.get("artist_mbid") else ""
                lines.append(f"  - {rel.get('type') or '?'}: {rel.get('artist') or ''}{attr}{mbid}")
        if not item.get("works") and not item.get("recording_relations") and not item.get("error"):
            lines.append("- 无关联 work（建 Work 时注意别与已有同名词条重复）")
        lines.append("")
    if not lines:
        return ""
    return "\n".join(lines).rstrip() + "\n\n以上为自动查询/抓取结果，必须逐条人工核对后再挂载；ISWC 查不到就留空。"



LYRIC_SITE_INTERNATIONAL = (
    {"name": "Genius", "url": "https://genius.com/search?q={q}"},
    {"name": "Musixmatch", "url": "https://www.musixmatch.com/search/{q}"},
    {"name": "LyricsTranslate", "url": "https://lyricstranslate.com/en/search?q={q}"},
)
LYRIC_SITE_JAPANESE = (
    {"name": "J-Lyric.net", "url": "https://search.j-lyric.net/index.php?kt={q}&ct=2"},
    {"name": "Uta-Net", "url": "https://www.uta-net.com/search/?Keyword={q}"},
    {"name": "UtaMap", "url": "https://www.utamap.com/searchkasi.php?searchname={q}&act=search"},
    {"name": "UtaTen", "url": "https://utaten.com/search?keyword={q}"},
)
JAPANESE_TEXT_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf]")
MAX_LYRICS_CANDIDATE_TRACKS = 12




def looks_japanese(text: str) -> bool:
    """标题/艺人含日文假名或 CJK 扩展区时，追加日文歌词站候选。"""
    return bool(JAPANESE_TEXT_RE.search(text or ""))




def lyrics_search_candidates(track_title: str, artist: str) -> list[dict[str, str]]:
    """为单曲构造 MB lyrics relationship 白名单站点的歌词搜索链接。

    输出的是各站「搜索页」直达链接——用户进站确认最终歌词页后，把那条 URL
    挂到 Work / Recording 的 lyrics relationship 上即可（白名单外站点会被 MB 拒绝）。
    纯离线构造，不触发任何网络请求。
    """
    query = quote(f"{track_title} {artist}".strip())
    if not track_title or not query:
        return []
    sites = list(LYRIC_SITE_INTERNATIONAL)
    if looks_japanese(f"{track_title} {artist}"):
        sites += LYRIC_SITE_JAPANESE
    return [{"site": site["name"], "url": site["url"].format(q=query), "whitelisted": True} for site in sites]




def lyrics_candidates_for_tracks(tracks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """逐曲生成 lyrics 候选；超过预算的曲目跳过（提示人工）。

    只生成不抓取：白名单站点普遍有 WAF，自动解析留给部署环境验证后可做增强。
    """
    items: list[dict[str, Any]] = []
    for track in tracks[:MAX_LYRICS_CANDIDATE_TRACKS]:
        title = first(track.get("title")) or ""
        artist = first(track.get("artist")) or ""
        if not title:
            continue
        links = lyrics_search_candidates(title, artist)
        if not links:
            continue
        items.append({"track": title, "artist": artist, "links": links})
    return items




def likely_compilation(title: str, source_data: list[dict[str, Any]]) -> tuple[bool, str]:
    terms = r"compilation|best|greatest|collection|selection|精选|合集|合辑|歌单|夏に聴きたい"
    if re.search(terms, title, re.I):
        return True, "标题包含合辑/精选语义，建议人工确认。"
    if any(str(item.get("secondary_types") or "").lower().find("compilation") >= 0 for item in source_data):
        return True, "链接来源标记为 Compilation。"
    return False, "未能从公开来源确认 Compilation，请根据发行页面和官方署名人工判断。"




_NATIVE_SCRIPT_RE = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]")


def _has_native_script(value: Any) -> bool:
    """标题是否含假名 / 汉字 / 谚文等原生文字，而非纯拉丁字母转写。"""
    return bool(_NATIVE_SCRIPT_RE.search(first(value)))


def _native_track_count(tracks: list[dict[str, Any]]) -> int:
    return sum(1 for track in tracks or [] if _has_native_script(track.get("title")))


def choose_primary_tracks(
    candidates: list[list[dict[str, Any]]], prefer_native: bool = False
) -> list[dict[str, Any]]:
    """从多源曲目表中选主表。

    日区链接时，Apple 页面偶尔会按访问者 locale 返回罗马音，而 iTunes JP
    storefront 仍是日文原名；此时在完整度相近的候选里优先原生文字更多的表，
    避免 Deezer / Spotify 的英文或罗马音标题抢占。完整度明显不足的表不参与，
    以免只为一两首日文标题丢掉整张曲目表。
    """
    nonempty = [tracks for tracks in candidates if tracks]
    if not nonempty:
        return []
    if not prefer_native:
        return nonempty[0]
    max_count = max(len(tracks) for tracks in nonempty)
    eligible = [
        (index, tracks)
        for index, tracks in enumerate(nonempty)
        if len(tracks) >= max(1, (max_count * 4 + 4) // 5)
    ]
    return max(eligible, key=lambda item: (_native_track_count(item[1]), -item[0]))[1]


def choose_release_text(
    mb_value: Any,
    native_candidates: list[Any],
    fallback_values: list[Any],
    prefer_native: bool = False,
) -> str:
    """选发行 / 艺人标题：只用链接查询数据，MB 值严禁回填。

    mb_value 参数仅为兼容旧调用保留，永不采用。日区链接时在链接来源中
    优先原生文字标题，避免平台罗马音版本抢占日文原名。
    """
    del mb_value
    if prefer_native:
        native = next((first(value) for value in native_candidates if _has_native_script(value)), "")
        if native:
            return native
    return next((first(value) for value in fallback_values if first(value)), "")


def merge_tracks(primary_tracks: list[dict[str, Any]], mb_tracks_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """返回链接查询曲目表；MB 曲目严禁合并 / 覆盖 / 补缺。

    mb_tracks_data 参数仅为兼容旧调用保留，永不采用：标题、艺人、时长、
    ISRC、Recording MBID 等都不得从 MB 回填。MB 匹配信息在报告中单独
    作为已有条目提示展示。
    """
    del mb_tracks_data
    return [dict(track) for track in primary_tracks or []]




def track_slot(track: dict[str, Any]) -> tuple[str, str]:
    return first(track.get("disc")) or "1", first(track.get("number"))




def fill_missing_isrc(tracks: list[dict[str, Any]], donors: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    """MusicBrainz 的曲目没有 ISRC 字段，用 Deezer / Spotify 的同碟同轨号补上；只填空值，不覆盖已有数据。"""
    by_slot: dict[tuple[str, str], str] = {}
    for donor in donors:
        for track in donor or []:
            isrc = first(track.get("isrc"))
            if isrc:
                by_slot.setdefault(track_slot(track), isrc)
    if not by_slot:
        return tracks
    for track in tracks:
        if not first(track.get("isrc")):
            track["isrc"] = by_slot.get(track_slot(track), "")
    return tracks




# 切分用户粘贴的一串链接：换行 / 分号，以及「逗号后面紧跟一个新链接」。
# 纯按 [\n,;]+ 切会把查询参数里带逗号的链接（?ids=1,2）截断，
# 前端 app.js 的 collectUrls 用的是同一套规则。
SOURCE_URL_SPLIT_RE = re.compile(r"[\n;]+|,\s*(?=https?://)", re.I)




def split_source_urls(value: Any, warnings: list[dict[str, str]] | None = None) -> list[str]:
    """把输入框 / 请求体里的一串链接切成列表，并丢掉抓不了的协议。

    ⚠ 危险协议必须在这里就拦掉。原来只判断「有没有 scheme」，
    `javascript:alert(1)` 有 scheme 就被原样放行入库，最后以「输入链接」
    的名义渲染成 `<a href="javascript:...">` —— escapeHtml 只处理字符、不处理协议头，
    点一下就在报告页里执行；配合 #copy-share 生成的 ?urls=... 分享链接，
    这就是一个「点开就中招」的完整入口。所以这里复用 check_outbound 的第一道闸。
    """
    raw_values = value if isinstance(value, list) else SOURCE_URL_SPLIT_RE.split(first(value))
    result: list[str] = []
    for item in raw_values:
        url = first(item).strip().strip("\u200b")
        if not url:
            continue
        if url.startswith("//"):
            url = f"https:{url}"  # 协议相对写法（//example.com/x）
        scheme = urlparse(url).scheme.lower()
        if scheme not in ("http", "https"):
            if scheme and warnings is not None:
                # 有协议头但不是 http/https：明确回一条 warning，别静默丢弃。
                # 没有协议头的（比如用户把专辑名填进了链接框）保持原样忽略。
                warnings.append({"source": "输入链接", "warning": f"已忽略非 http/https 链接：{url[:80]}"})
            continue
        if url not in result:
            result.append(url)
    return result




def comparable_sources(apple_data: dict[str, Any], mb_data: dict[str, Any], page_summaries: list[dict[str, Any]], extra_records: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if apple_data:
        records.append({"name": "Apple/iTunes", **apple_data})
    if mb_data:
        records.append({"name": "MusicBrainz（仅参考）", **mb_data})
    for page in page_summaries:
        if page.get("status") == "ok":
            records.append({"name": page.get("source") or "输入页面", **page})
    for item in extra_records or []:
        name = item.get("source") or "补充来源"
        existing = next((record for record in records if record.get("name") == name), None)
        if existing is not None:
            for key, value in item.items():
                if key not in ("source", "url") and value and not existing.get(key):
                    existing[key] = value
        else:
            record = dict(item)
            record["name"] = name
            records.append(record)
    fields = [
        ("Title", "title"), ("Artist", "artist"), ("Date", "date"), ("Label", "label"),
        ("Catalog number", "catalog_number"), ("Barcode", "barcode"), ("Track count", "track_count"),
        ("Primary type", "primary_type"),
    ]
    comparison: list[dict[str, Any]] = []
    for label, key in fields:
        values = [{"source": record.get("name", ""), "value": record.get(key, "")} for record in records if record.get(key, "") not in ("", None, 0)]
        distinct = {re.sub(r"\s+", "", str(item["value"])).casefold() for item in values}
        if not values:
            status = "missing"
            note = "公开来源未提供"
        elif len(distinct) == 1:
            status = "match"
            note = "来源一致"
        else:
            status = "conflict"
            note = "来源存在差异；MusicBrainz 仅供参考，不回填报告或填报种子"
        comparison.append({"field": label, "key": key, "status": status, "values": values, "note": note})
    return comparison




def search_candidates(album_name: str, artist_name: str = "") -> dict[str, Any]:
    candidates: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    try:
        term = " ".join(item for item in [artist_name, album_name] if item).strip()
        if term:
            rows = spotify_related_rows(term, album_name)
            for item in rows:
                candidates.append({
                    "source": "Spotify",
                    "title": first(item.get("name")),
                    "artist": " / ".join(first(artist.get("name")) for artist in item.get("artists") or [] if isinstance(artist, dict) and first(artist.get("name"))),
                    "date": iso_date(item.get("release_date")),
                    "track_count": item.get("total_tracks") or 0,
                    "url": f"https://open.spotify.com/album/{first(item.get('id'))}",
                    "id": first(item.get("id")),
                })
    except FetchError as exc:
        errors.append({"source": "Spotify", "error": str(exc)})
    try:
        term = " ".join(item for item in [artist_name, album_name] if item).strip()
        apple_raw = fetch_json(f"https://itunes.apple.com/search?term={quote(term)}&entity=album&limit=25")
        for item in apple_raw.get("results") or []:
            if item.get("wrapperType") != "collection":
                continue
            data = normalize_itunes({"results": [item]})
            data["track_count"] = item.get("trackCount") or 0
            if album_name and not title_is_related(data.get("title"), album_name):
                continue
            candidates.append({
                "source": "Apple/iTunes",
                "title": data.get("title", ""),
                "artist": data.get("artist", ""),
                "date": data.get("date", ""),
                "track_count": data.get("track_count", 0),
                "url": data.get("url", ""),
                "cover": data.get("artwork_url", ""),
                "id": data.get("collection_id", ""),
            })
    except FetchError as exc:
        errors.append({"source": "Apple/iTunes", "error": str(exc)})
    # 如果专辑名搜不到，再查「歌曲名」；很多用户输入的其实是曲名（如 ご褒美しよっ！）
    track_candidates: list[dict[str, Any]] = []
    apple_song_fallback: list[dict[str, Any]] = []
    try:
        if album_name:
            apple_songs = fetch_json(f"https://itunes.apple.com/search?term={quote(album_name)}&entity=song&limit=25")
            for item in apple_songs.get("results") or []:
                track_title = first(item.get("trackName"))
                if not track_title:
                    continue
                row = {
                    "source": "Apple Music 曲目",
                    "title": first(item.get("collectionName")) or track_title,
                    "track_title": track_title,
                    "artist": first(item.get("artistName")),
                    "date": iso_date(item.get("releaseDate")),
                    "track_count": item.get("trackCount") or 0,
                    "url": first(item.get("collectionViewUrl")) or first(item.get("trackViewUrl")),
                    "cover": first(item.get("artworkUrl100")),
                    "id": str(item.get("collectionId") or item.get("trackId") or ""),
                }
                if title_is_related(track_title, album_name):
                    track_candidates.append(row)
                elif len(apple_song_fallback) < 3:
                    apple_song_fallback.append({**row, "source": "Apple Music 曲目（可能本地化标题）"})
                continue
    except FetchError as exc:
        errors.append({"source": "Apple Music 曲目", "error": str(exc)})
    try:
        if album_name:
            for item in spotify_related_rows(album_name, album_name, kind="track", limits=(12, 11, 13)):
                track_id = first(item.get("id"))
                if not track_id:
                    continue
                track = spotify_track(track_id)
                if not track or not title_is_related(track.get("title"), album_name):
                    continue
                track_candidates.append({
                    "source": "Spotify 曲目",
                    "title": track.get("album") or track.get("title"),
                    "track_title": track.get("title"),
                    "artist": track.get("artist"),
                    "date": track.get("date"),
                    "track_count": 0,
                    "url": track.get("url"),
                    "cover": track.get("image"),
                    "id": track.get("id"),
                })
    except FetchError as exc:
        errors.append({"source": "Spotify 曲目", "error": str(exc)})
    # 只有专辑精确匹配不存在时，才展示歌曲结果；避免「Who am I?」这类重名标题被大量曲目淹没

    # 专辑名搜索对重名专辑很弱，再用艺人维度补一轮 Apple 结果
    artist_terms: list[str] = []
    if artist_name.strip():
        artist_terms.append(artist_name.strip())
    for item in candidates:
        if item["source"] != "Spotify" or not title_match_key(item.get("title")) == title_match_key(album_name):
            continue
        for name in first(item.get("artist")).split(" / "):
            name = name.strip()
            if name and name not in artist_terms:
                artist_terms.append(name)
        if len(artist_terms) >= 3:
            break
    for term in artist_terms[:3]:
        known = {item["id"] for item in candidates if item["source"].startswith("Apple/iTunes")}
        for data in itunes_artist_albums(term):
            if data.get("collection_id") in known:
                continue
            if album_name and not title_is_related(data.get("title"), album_name):
                continue
            candidates.append({
                "source": "Apple/iTunes（按艺人）",
                "title": data.get("title", ""),
                "artist": data.get("artist", ""),
                "date": data.get("date", ""),
                "track_count": data.get("track_count", 0),
                "url": data.get("url", ""),
                "cover": data.get("artwork_url", ""),
                "id": data.get("collection_id", ""),
            })
    try:
        query = f'release:"{mb_query_escape(album_name)}"'
        if artist_name:
            query += f' AND artist:"{mb_query_escape(artist_name)}"'
        search = mb_request("release", {"query": query, "limit": "15", "fmt": "json"})
        for item in search.get("releases") or []:
            if album_name and not title_is_related(item.get("title"), album_name):
                continue
            candidates.append({
                "source": "MusicBrainz",
                "title": first(item.get("title")),
                "artist": mb_search_artist(item),
                "date": first(item.get("date")),
                "track_count": item.get("track-count") or 0,
                "url": f"https://musicbrainz.org/release/{first(item.get('id'))}" if first(item.get("id")) else "",
                "id": first(item.get("id")),
            })
    except FetchError as exc:
        errors.append({"source": "MusicBrainz", "error": str(exc)})

    album_exact = any(
        not item.get("track_title") and title_match_key(item.get("title")) == title_match_key(album_name)
        for item in candidates
    ) if album_name else False
    if not album_exact:
        candidates.extend(track_candidates)
        candidates.extend(apple_song_fallback[:1])

    def candidate_search_title(candidate: dict[str, Any]) -> str:
        return first(candidate.get("track_title")) or first(candidate.get("title"))

    def identity(candidate: dict[str, Any]) -> tuple[str, str]:
        return candidate_search_title(candidate).casefold(), first(candidate.get("artist")).casefold().replace(" ", "")

    # 被多个来源同时命中的专辑更可信（例如 Spotify 与 Apple 都返回了同一张），排序时优先
    corroboration = Counter(identity(item) for item in candidates)

    def rank(candidate: dict[str, Any]) -> tuple[int, int, int, int, int, int, int]:
        title = candidate_search_title(candidate).casefold()
        artist = first(candidate.get("artist")).casefold().replace(" ", "")
        title_exact = int(title_match_key(title) == title_match_key(album_name))
        artist_exact = int(bool(artist_name) and artist == artist_name.casefold().replace(" ", ""))
        track_kind = int(bool(candidate.get("track_title")))
        localized_title = int("本地化" in first(candidate.get("source")))
        cross_source = corroboration.get(identity(candidate), 1)
        title_contains = int(bool(album_name) and album_name.casefold() in title)
        complete = int(bool(candidate.get("date")) and bool(candidate.get("track_count")))
        return title_exact, artist_exact, track_kind, localized_title, cross_source, title_contains, complete

    candidates.sort(key=rank, reverse=True)
    for candidate in candidates:
        candidate["match_type"] = "exact" if title_match_key(candidate_search_title(candidate)) == title_match_key(album_name) else "related"
    visible = candidates[:18]
    exact_found = any(item.get("match_type") == "exact" for item in candidates)
    source_counts = Counter(item.get("source", "") for item in visible)
    return {
        "query": {"album_name": album_name, "artist_name": artist_name},
        "candidates": visible,
        "exact_found": exact_found,
        "source_counts": dict(source_counts),
        "errors": errors,
    }




def song_recording_edit_note(
    song: dict[str, Any],
    recording: dict[str, Any],
    source_urls: list[str],
    isrc_provenance: str = "",
    apple_credits: list[dict[str, Any]] | None = None,
) -> str:
    """单曲模式的 Recording Edit note 草稿。

    专辑模式那边已经是 MB 社区通行的「Action + Sources」写法（见 build_report
    的 edit_notes["release"]），单曲模式原来还是中文说明句 + 中文键名，两边风格
    不一致，复制到 MB 编辑框时显得突兀。这里统一成同一套结构。

    **字段一个都不能少**：原来那份草稿里的时长 / ISRC / ISWC / 发行日期，以及
    「现有 recording：<url>」这条消歧指针，都是 MB 志愿者判断「该复用还是该新建」
    的依据 —— 只换成漂亮模板而删掉它们，note 反而不如原来有用。所以这里是
    **重排 + 补充**，不是替换。

    溯源说明同样重要：ISRC 到底是平台自己给的，还是第三方目录（Sonovault /
    Soundcharts）交叉引用来的，可信度不同，必须写清楚。
    """
    title = first(song.get("title")) or "(untitled)"
    artist = first(song.get("artist")) or "(unknown artist)"
    lines: list[str] = [
        f"Recording/work metadata preparation for {title} by {artist}.",
        "",
        "Sources:",
    ]
    for url in source_urls:
        if url:
            lines.append(f"- {url}")
    if not source_urls:
        lines.append("- (no source URL provided)")

    # 已核对的字段：逐条写清楚，空值直接说「未确认」，不让人猜
    verified: list[str] = []
    if song.get("length"):
        verified.append(f"Length: {song['length']}")
    if song.get("isrc"):
        verified.append(f"ISRC: {song['isrc']}" + (f" (verified via {isrc_provenance})" if isrc_provenance else ""))
    if song.get("iswc"):
        verified.append(f"ISWC: {song['iswc']}")
    if song.get("release_date"):
        verified.append(f"Release date: {song['release_date']}")
    if song.get("album"):
        verified.append(f"Album: {song['album']}")
    if verified:
        lines += ["", "Verified metadata:"] + [f"- {item}" for item in verified]

    # 词曲 Credits 的出处：Apple 页面是版权方侧数据，值得单独说一句
    credits_urls = [first(credit.get("source_url")) for credit in (apple_credits or []) if credit.get("source_url")]
    if credits_urls:
        lines += ["", "Composer/Lyricist credits sourced from Apple Music credits page:"] + [f"- {url}" for url in credits_urls]

    # 消歧指针：MB 里已经有这条 recording 时，明确给出，避免重复建
    if recording.get("mbid"):
        lines += [
            "",
            f"Existing recording already in MusicBrainz: {recording.get('url') or ''}",
            "Please confirm this is the same version (check artist / length / ISRC against the release) "
            "and reuse it rather than creating a duplicate. Note that studio, live, cover and re-recordings "
            "are separate recordings.",
        ]
    else:
        lines += [
            "",
            "No existing recording was found in MusicBrainz for this track. "
            "This is a new recording entry to be added under the release it belongs to.",
        ]

    lines += [
        "",
        "ISWC and collecting-society identifiers are left blank unless they can be verified from an "
        "authoritative source. ISRC is taken from the release side.",
    ]
    return "\n".join(lines)




def build_song_report(primary_url: str, source_urls: list[str], song_source: str = "apple", song_id: str = "", album_name: str = "", artist_name: str = "") -> dict[str, Any]:
    """单曲链接的独立报告：聚焦「这一首歌」的资料（recording / work / credits / 歌词候选）。

    平台支持：apple（music.apple.com/…/song/…）、spotify（open.spotify.com/track/…）、
    deezer（deezer.com/track/…）。三种来源都归一化成同样的 song 字段，MB 检索与
    歌词候选等下游逻辑与平台无关。

    与专辑报告（build_report）并列：单曲查询里有用的是 recording、ISRC、词曲作者、
    Apple Credits、歌词页候选这些「歌曲级」信息；专辑的条码、品番、发行地区、整张
    tracklist 与它无关，所以不复用专辑模板。所属专辑只作为一条「线索」给出，并带
    一键切到专辑资料查询的链接，需要建专辑时再走专辑报告。
    """
    CACHE_STATS.hit = 0
    CACHE_STATS.miss = 0
    source_errors: list[dict[str, str]] = []
    source_warnings: list[dict[str, str]] = []
    api_notes: list[str] = []
    sources: list[dict[str, Any]] = []

    # ---- 1. 平台数据源：单曲的权威基础字段（时长 / ISRC / 所属专辑）----
    song: dict[str, Any] = {}
    platform_label = {"apple": "Apple Music", "spotify": "Spotify", "deezer": "Deezer"}.get(song_source, song_source)
    if song_source == "apple":
        try:
            data = fetch_json(f"https://itunes.apple.com/lookup?id={quote(song_id)}")
            track = next((item for item in data.get("results") or [] if item.get("wrapperType") == "track"), {})
            if track:
                artwork = first(track.get("artworkUrl100"))
                if artwork:
                    artwork = artwork.replace("100x100bb", "1000x1000-999")
                song = {
                    "title": first(track.get("trackName")),
                    "artist": first(track.get("artistName")),
                    "album": first(track.get("collectionName")),
                    "album_platform_id": str(track.get("collectionId") or ""),
                    "album_source": platform_label,
                    "album_url": normalize_mb_url(first(track.get("collectionViewUrl"))),
                    "track_url": first(track.get("trackViewUrl")).split("&uo=")[0],
                    "length": format_duration(track.get("trackTimeMillis")),
                    "isrc": clean_value(track.get("isrc")),
                    "iswc": "",
                    "release_date": iso_date(track.get("releaseDate")),
                    "genre": first(track.get("primaryGenreName")),
                    "copyright": clean_value(track.get("copyright")),
                    "artwork_url": artwork,
                }
                sources.append({"name": platform_label, "status": "ok", "url": song.get("track_url") or primary_url, "summary": song})
        except FetchError as exc:
            source_errors.append({"source": "Apple/iTunes", "error": f"单曲查询失败：{exc}"})
    elif song_source == "spotify":
        try:
            data = spotify_track(song_id)
            if data.get("id"):
                song = {
                    "title": data["title"],
                    "artist": data["artist"],
                    "album": data["album"],
                    "album_platform_id": data["album_id"],
                    "album_source": platform_label,
                    "album_url": data["album_url"],
                    "track_url": data["url"],
                    "length": data["length"],
                    "isrc": clean_value(data["isrc"]),
                    "iswc": "",
                    "release_date": data["date"],
                    "genre": "",
                    "artwork_url": data["image"],
                }
                sources.append({"name": "Spotify", "status": "ok", "url": data["url"], "summary": song})
        except FetchError as exc:
            source_errors.append({"source": "Spotify", "error": f"单曲查询失败：{exc}"})
    elif song_source == "deezer":
        try:
            data = deezer_track(song_id)
            if data.get("id"):
                song = {
                    "title": data["title"],
                    "artist": data["artist"],
                    "album": data["album"],
                    "album_platform_id": data["album_id"],
                    "album_source": platform_label,
                    "album_url": data["album_url"],
                    "track_url": data["url"],
                    "length": data["length"],
                    "isrc": clean_value(data["isrc"]),
                    "iswc": "",
                    "release_date": data["date"],
                    "genre": "",
                    "artwork_url": data["image"],
                }
                sources.append({"name": "Deezer", "status": "ok", "url": data["url"], "summary": song})
        except FetchError as exc:
            source_errors.append({"source": "Deezer", "error": f"单曲查询失败：{exc}"})
    sources_ok = any(item.get("status") == "ok" for item in sources)
    if not first(song.get("title")) or not sources_ok:
        return {
            "needs_selection": True,
            "reason": f"无法解析该单曲链接（{platform_label} 查不到这首歌）。请确认链接有效，或改用专辑 / 播放列表链接。",
            "query": {"album_name": album_name, "artist_name": artist_name},
        }

    # ---- 1.5 Sonovault / Soundcharts 补 ISRC / ISWC（可选：配置对应环境变量后生效）----
    #    平台没给 ISRC（主要是 Spotify 代理）时，先用 Sonovault 免费 API 交叉引用补；
    #    Sonovault 未命中（曲库未收录 / CJK 标题不索引）且单曲来源是 apple/spotify/deezer
    #    时，再用 Soundcharts 按平台曲目 ID 直查（不依赖模糊搜索，更精确）。
    #    两边都搜不到就静默，不制造噪音；平台已给的 ISRC 绝不覆盖。
    #    isrc_provenance 记录 ISRC 的出处，Edit note 要写「这个 ISRC 是谁给的」，
    #    MB 志愿者才能判断可不可信（平台自己给的 vs 第三方目录交叉引用的可信度不同）。
    isrc_provenance = ""
    if not song.get("isrc"):
        try:
            sv = sonovault_track_search(song.get("title") or "", song.get("artist") or "")
        except FetchError as exc:
            sv = {}
            source_errors.append({"source": "Sonovault", "error": f"ISRC 补查失败：{exc}"})
        if sv:
            if not song.get("isrc") and sv.get("isrc"):
                song["isrc"] = sv["isrc"]
                isrc_provenance = "Sonovault"
            if sv.get("iswc"):
                song["iswc"] = sv["iswc"]
            api_notes.append(f"ISRC 来自 Sonovault 交叉引用（{sv.get('title') or '同名单曲'} · {sv.get('source_url') or 'sonovault.now'}）")
        elif song_source in SOUNDCHARTS_PLATFORMS:
            try:
                sc = soundcharts_song_by_platform_id(song_source, song_id)
            except FetchError as exc:
                sc = {}
                source_warnings.append({"source": "Soundcharts", "warning": f"ISRC 补查失败（可选数据源，已跳过）：{exc}"})
            if sc:
                if not song.get("isrc") and sc.get("isrc"):
                    song["isrc"] = sc["isrc"]
                    isrc_provenance = "Soundcharts"
                if sc.get("iswc"):
                    song["iswc"] = sc["iswc"]
                api_notes.append(f"ISRC 来自 Soundcharts 交叉引用（{sc.get('title') or '同名单曲'} · {sc.get('source_url') or 'soundcharts.com'}）")
    elif song.get("isrc"):
        isrc_provenance = platform_label

    # ---- 2. MusicBrainz recording 搜索（歌名 + 艺人）----
    recording: dict[str, Any] = {}
    mb_error = ""
    try:
        rows = mb_search_recording(song["title"], song["artist"])
        if rows:
            best = rows[0]
            recording = {
                "mbid": best["mbid"],
                "url": best["url"],
                "title": best["title"],
                "artist": best["artist"],
                "isrc": best["isrc"],
                "length": best["length"],
                "score": best["score"],
                "releases": best["releases"],
                "suggested": len(rows) > 1,
            }
    except FetchError as exc:
        mb_error = f"recording 搜索失败：{exc}"
        source_errors.append({"source": "MusicBrainz", "error": mb_error})
    # 这条提示只看 MusicBrainz 自己的成败：source_errors 里混着 Apple/Spotify/Deezer/
    # Sonovault 的错误，拿它判断 MB 会把「正常」说成「不可用」；而 MB 真的挂了时
    # （mb_error 非空）又一条提示都不写，恰好漏掉最该看到的那句。
    if mb_error:
        api_notes.append("MusicBrainz 查询在本次环境中不可用")
    elif song["title"] or song["artist"]:
        # 歌名与艺人都为空时 mb_search_recording 直接返回空列表、根本没发请求，别报「正常」
        api_notes.append("MusicBrainz recording 搜索正常（MB 限速 1 req/s，慢属正常）")

    # ---- 3. Work 关系：recording → work / composer / lyricist ----
    work_relations: dict[str, Any] = {
        "status": "skipped",
        "notice": "没有可查询的 recording：MusicBrainz 里没找到这首歌的录音。先在 MB 建好 recording（或先从专辑发行建库），再来查询它已挂的 work 关系。",
        "items": [], "query_count": 0, "failed": 0, "limited": 0,
        "work_count": 0, "relation_count": 0, "apple_credits": [],
        "markdown": "",
    }
    if recording.get("mbid"):
        try:
            result = mb_work_rels_for_recording(recording["mbid"])
            works = result["works"]
            rec_rels = result["recording_relations"]
            work_count = len(works)
            relation_count = len(works) + len(rec_rels)
            work_relations = {
                "status": "ok" if work_count or relation_count else "empty",
                "notice": (f"已查到 MusicBrainz 上这首歌的 recording（{recording['mbid']}）下的 {relation_count} 条关系" if work_count or relation_count
                           else "recording 已存在，但它还没挂任何 work / artist 关系——可在 MB 页面上直接新建 Work 并挂 composer / lyricist / producer。"),
                "items": [{
                    "track": song["title"],
                    "recording_mbid": recording["mbid"],
                    "recording_url": recording["url"],
                    "works": works,
                    "recording_relations": rec_rels,
                    "error": "",
                }],
                "query_count": 1, "failed": 0, "limited": 0,
                "work_count": work_count, "relation_count": relation_count,
                "apple_credits": [],
                "markdown": "",
            }
        except FetchError as exc:
            work_relations["status"] = "failed"
            work_relations["failed"] = 1
            work_relations["notice"] = f"查询 recording 的 work 关系失败：{exc}"

    # ---- 4. Apple 歌曲页 Credits（版权方侧，不依赖 MB）----
    #    apple 来源直接用输入页；spotify/deezer 来源先在 iTunes 搜同名同艺人的单曲，
    #    拿到 Apple Music 页面再抓 Credits（同一首歌，词曲/制作团队通用）。
    apple_credits: list[dict[str, Any]] = []
    credit_url = primary_url if song_source == "apple" else ""
    if song_source != "apple":
        try:
            term = quote(f"{song['title']} {song['artist']}")
            search = fetch_json(f"https://itunes.apple.com/search?term={term}&entity=song&limit=5")
            for item in search.get("results") or []:
                if item.get("wrapperType") != "track":
                    continue
                candidate = first(item.get("trackViewUrl"))
                found_name = first(item.get("trackName"))
                found_artist = first(item.get("artistName"))
                if not candidate:
                    continue
                # Apple 标题可能把全角标点换成半角（"その結婚、正気ですか？" vs "?"），
                # 用艺人完全一致 + 标题模糊匹配来判定是同一首歌
                if (found_artist and found_artist == song["artist"]) or (found_name and title_is_related(found_name, song["title"])):
                    credit_url = candidate.split("&uo=")[0]
                    break
        except FetchError:
            pass
    credit = collect_apple_credits(credit_url, song["title"]) if credit_url else {}
    if credit:
        apple_credits.append(credit)
        work_relations["apple_credits"] = apple_credits
        if work_relations["status"] == "skipped":
            work_relations["status"] = "credits_only"
            work_relations["notice"] = "MB 尚未匹配到这首歌的 recording，无法查现有关联；已从 Apple Music 页面抓到 Credits，可直接作为新建 Work / Recording 时挂 relationship 的依据。"
        work_relations["markdown"] = work_relations_markdown(work_relations.get("items") or [], apple_credits)
    else:
        source_warnings.append({"source": "Apple Music Credits", "warning": "没抓到对应歌曲页的 Credits（可能是 WAF / 页面结构变化 / iTunes 搜不到同名单曲）。词曲作者/制作信息需从其他官方渠道人工补齐。"})

    # ---- 5. 歌词 URL relationship 候选（白名单站点搜索页直达）----
    lyric_links = lyrics_search_candidates(song["title"], song["artist"])
    lyrics_candidates = [{"track": song["title"], "artist": song["artist"], "links": lyric_links}] if lyric_links else []

    # ---- 6. 外部链接：当前平台单曲页 + MB recording 已挂的 URL ----
    external_links: list[dict[str, str]] = []
    track_rel = "purchase for download" if song_source == "apple" else "streaming"
    if song.get("track_url"):
        external_links.append({"site": platform_label, "relationship": track_rel, "url": song["track_url"], "source": platform_label})
    if recording.get("mbid"):
        try:
            rec_urls = mb_request(f"recording/{recording['mbid']}", {"inc": "url-rels", "fmt": "json"})
            for relation in rec_urls.get("relations") or []:
                resource = first((relation.get("url") or {}).get("resource"))
                site, _ = site_info(resource)
                if site and resource and resource != song.get("track_url"):
                    external_links.append({"site": site, "relationship": first(relation.get("type")) or "url", "url": resource, "source": "MusicBrainz"})
        except FetchError:
            pass

    # ---- 7. 交付材料：核对清单 / Edit note 草稿 ----
    checklist: list[dict[str, str]] = []
    if recording.get("mbid"):
        checklist.append({"label": "确认 recording 就是这一版", "reason": f"MB 匹配到录音 {recording['mbid']}（score {recording.get('score')}）。看艺人/时长/ISRC 与发行版本一致；同名不同版（现场、翻唱、重录）别混。"})
        if recording.get("releases"):
            checklist.append({"label": "确认 recording 归属的发行", "reason": f"这首歌已出现在：{'、'.join(recording['releases'])}。挂关系时 recording 选对，别在别的发行下重复建。"})
    else:
        checklist.append({"label": "先在 MusicBrainz 建 / 找 recording", "reason": "MB 里还没有这首歌的录音。Add recording 时用下方 Edit note 草稿的字段；或在所属专辑 Release 的曲目表里建。"})
    checklist.append({"label": "逐条核对 Apple Credits 后再挂关系", "reason": "Apple 页面 Credits 是版权方侧数据，作曲/作词/制作/工程按页面角色挂；角色名随页面语言变化，别硬译。"})
    if lyric_links:
        checklist.append({"label": "歌词页候选人工确认后挂 lyrics 关系", "reason": "MB 的 lyrics relationship 只允许白名单站点。在各站搜索页确认到歌词页后，把最终 URL 挂到 Work / Recording 上，别挂搜索页。"})
    checklist.append({"label": "ISRC / ISWC 原则", "reason": "ISRC 以发行侧数据为准；ISWC 查不到就留空，不要从别的歌曲复制。"})

    edit_notes: dict[str, str] = {}
    edit_notes["recording"] = song_recording_edit_note(
        song, recording, source_urls, isrc_provenance, apple_credits
    )
    if work_relations.get("markdown"):
        edit_notes["work"] = work_relations["markdown"]

    return {
        "report_type": "song",
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "input": {"url": primary_url, "urls": source_urls, "song_source": song_source, "song_id": song_id},
        "song": song,
        "recording": recording,
        "apple_credits": apple_credits,
        "work_relations": work_relations,
        "lyrics_candidates": lyrics_candidates,
        "external_links": external_links,
        "manual_review": checklist,
        "edit_notes": edit_notes,
        "source_warnings": source_warnings,
        "source_errors": source_errors,
        "api_notes": api_notes,
        "sources": sources,
        "markdown": song_report_markdown(song, recording, work_relations, lyrics_candidates),
    }




def song_report_markdown(song: dict[str, Any], recording: dict[str, Any], work_relations: dict[str, Any], lyrics_candidates: list[dict[str, Any]]) -> str:
    """单曲报告的一份紧凑 Markdown，供「复制 / 下载」用。"""
    lines = [
        f"# {first(song.get('title'))}",
        "",
        f"- Artist: {first(song.get('artist'))}",
        f"- 时长: {first(song.get('length')) or '未确认'}",
        f"- ISRC: {first(song.get('isrc')) or '未确认'}",
        f"- ISWC: {first(song.get('iswc')) or '未确认'}",
        f"- 所属专辑: {first(song.get('album')) or '未确认'}（{first(song.get('album_url')) or '无链接'}）",
        f"- 发行日期: {first(song.get('release_date')) or '未确认'}",
        f"- 类型: {first(song.get('genre')) or '未确认'}",
    ]
    if song.get("track_url"):
        lines.append(f"- {first(song.get('album_source')) or '平台'}: {song['track_url']}")
    if recording.get("mbid"):
        lines += ["", "## MusicBrainz recording", f"- MBID: {recording['mbid']}", f"- URL: {recording['url']}",
                  f"- 匹配评分: {recording.get('score') or 0}", f"- 所在发行: {'、'.join(recording.get('releases') or []) or '未确认'}"]
    for credit in (work_relations.get("apple_credits") or []):
        lines += ["", f"## Apple Music Credits（{first(credit.get('source_url'))}）"]
        for group in credit.get("groups") or []:
            lines.append(f"- **{first(group.get('title')) or first(group.get('id'))}**")
            for item in group.get("items") or []:
                roles = "、".join(item.get("roles") or [])
                lines.append(f"  - {first(item.get('name'))}" + (f"（{roles}）" if roles else ""))
    if lyrics_candidates:
        lines += ["", "## Lyrics 候选（MB 白名单站点）"]
        for link in (lyrics_candidates[0].get("links") or []):
            lines.append(f"- {link.get('site')}: {link.get('url')}")
    return "\n".join(lines).rstrip() + "\n"




_OFFICIAL_SOURCE_DOMAINS = {
    "music.apple.com": "Apple Music", "itunes.apple.com": "Apple Music",
    "open.spotify.com": "Spotify", "deezer.com": "Deezer",
    "mora.jp": "mora", "ototoy.jp": "OTOTOY", "recochoku.jp": "レコチョク",
    "music.line.me": "LINE MUSIC", "music.amazon.co.jp": "Amazon Music",
    "music.amazon.com": "Amazon Music", "music.youtube.com": "YouTube Music",
    "tidal.com": "TIDAL", "qobuz.com": "Qobuz", "bandcamp.com": "Bandcamp",
}

def derive_status(source_urls):
    """Status 从输入链接来源推导：官方商店/流媒体平台 -> Official 并标注依据；
    无法判断 -> 留空待用户选。绝不取 MusicBrainz 的状态。"""
    for url in source_urls or []:
        host = (urlparse(url).hostname or "").lower()
        for domain, name in _OFFICIAL_SOURCE_DOMAINS.items():
            if host == domain or host.endswith("." + domain):
                return "Official", f"输入链接为官方平台 {name}，推导为 Official"
    return "", "输入链接来源无法判断发行状态，请人工选择"


def build_report(album_name: str, input_url: str = "", input_urls: Any = None, manual_catalog: str = "", artist_name: str = "") -> dict[str, Any]:
    # 清零后统计的是「这一次查询」的命中数，否则长跑的服务会把历史累计算进来，
    # 报告里那句「本次有 N 个命中缓存」就成了假数据
    CACHE_STATS.hit = 0
    CACHE_STATS.miss = 0
    source_errors: list[dict[str, str]] = []
    source_warnings: list[dict[str, str]] = []
    sources: list[dict[str, Any]] = []
    apple_data: dict[str, Any] = {}
    mb_data: dict[str, Any] = {}
    matched_by_title_only = False
    reverse_used = ""
    source_urls = split_source_urls(input_urls if input_urls is not None else input_url, source_warnings)
    if not source_urls and input_url:
        source_urls = split_source_urls(input_url, source_warnings)
    if not source_urls and album_name:
        source_urls = split_source_urls(album_name, source_warnings)
    primary_url = source_urls[0] if source_urls else ""
    if not source_urls and (album_name or artist_name):
        return {"needs_selection": True, "reason": "未填写链接，请先从候选结果中选择一张专辑", "query": {"album_name": album_name, "artist_name": artist_name}, "search": search_candidates(album_name, artist_name)}
    # 单曲链接走单曲报告：需要的字段（recording / work / credits / 歌词候选）与专辑报告几乎不重叠
    song_url_info = detect_song_url(primary_url) if source_urls else {}
    if song_url_info:
        return build_song_report(primary_url, source_urls, song_url_info["source"], song_url_info["track_id"], album_name, artist_name)
    # ---- 并行阶段 1：互相独立的上游来源 ----
    # 这些来源彼此不依赖（谁也不知道谁的结果），串行等着就是白等慢的那个。
    # Apple 故意不在这一批里：itunes_album_by_id 的整单区域切换要用 artist_hint，
    # 而 artist_hint 来自下面 page / Spotify / Deezer 的结果 —— 必须放到第二阶段。
    # MusicBrainz 也不在这一批：它有 1 req/s 的硬限制，走自己的限速通道（mb_request）。
    page_summaries: list[dict[str, Any]] = []
    spotify_data: dict[str, Any] = {}
    deezer_data: dict[str, Any] = {}
    deezer_reverse = ""

    stage1_tasks: list[Any] = []
    stage1_kinds: list[str] = []
    for url in source_urls:
        stage1_tasks.append(lambda u=url: source_page_summary(u))
        stage1_kinds.append("page")
    spotify_id = next((found for url in source_urls if (found := extract_spotify_id(url))), "")
    if spotify_id:
        stage1_tasks.append(lambda sid=spotify_id: spotify_album(sid))
        stage1_kinds.append("spotify")
    deezer_id = next((found for url in source_urls if (found := extract_deezer_id(url))), "")
    if deezer_id:
        stage1_tasks.append(lambda did=deezer_id: deezer_album(did))
        stage1_kinds.append("deezer")

    stage1_results = run_parallel(stage1_tasks)
    # 把 worker 线程里的缓存命中计数汇总回请求线程，否则「本次有 N 个命中缓存」恒为空
    merge_cache_stats([(item.hit_delta, item.miss_delta) for item in stage1_results])

    for index, outcome in enumerate(stage1_results):
        kind = stage1_kinds[index]
        if kind == "page":
            if outcome.error is not None:
                # source_page_summary 内部已经兜住 FetchError 并返回 unavailable，
                # 走到这里说明是意外异常：记一条警告，别让整次查询失败
                source_warnings.append({"source": "页面解析", "warning": f"读取页面失败：{outcome.error}"})
                continue
            summary = outcome.value
            if summary:
                page_summaries.append(summary)
        elif kind == "spotify":
            if outcome.error is not None:
                source_warnings.append({"source": "Spotify", "warning": f"Spotify 数据读取失败：{outcome.error}"})
            else:
                spotify_data = outcome.value or {}
        elif kind == "deezer":
            if outcome.error is not None:
                source_warnings.append({"source": "Deezer", "warning": f"Deezer 数据读取失败：{outcome.error}"})
            else:
                deezer_data = outcome.value or {}

    page_hint = next((item for item in page_summaries if item.get("status") == "ok" and (item.get("title") or item.get("artist"))), {})
    release_id, release_group_id = extract_mbids(primary_url)
    apple_id = extract_apple_id(primary_url)
    # Apple 的「专辑展开页」`.../album/<slug>/<albumId>?i=<trackId>`：apple_id 是专辑，
    # `?i=` 指向用户当前打开的那一轨。词曲/制作 Credits 只渲染在歌曲页（专辑页不渲染），
    # collect_apple_credits() 会按 trackId 改写成歌曲页去抓，所以这里要先把 trackId 取出来，
    # 并借 iTunes lookup 拿到曲目名做 Credits 的标题（拿不到就留空，报告里回落成「(歌曲)」）。
    # 纯单曲链接（没有 albumId）到不了这里：上面 detect_song_url() 已把它路由进单曲报告。
    apple_track_id = extract_apple_song_id(primary_url) if apple_id else ""
    apple_track_album: dict[str, Any] = {}
    if apple_track_id:
        try:
            apple_track_album = itunes_album_from_song(apple_track_id)
        except FetchError as exc:
            source_warnings.append({"source": "Apple/iTunes", "warning": f"链接里的曲目信息读取失败，Apple Credits 会缺曲目名：{exc}"})
        linked_album = apple_track_album.get("collection_id")
        if linked_album and linked_album != apple_id:
            # `?i=` 指的是另一张专辑里的曲目（分享链接里常见）：那份 credits 属于那张专辑，
            # 贴到本张上就是错数据，宁可留空。
            source_warnings.append({"source": "Apple/iTunes", "warning": f"链接里的 ?i={apple_track_id} 属于专辑 {linked_album}，与链接的专辑 {apple_id} 不一致，已跳过 Apple Credits 采集"})
            apple_track_id = ""
    if deezer_data and not page_hint and deezer_id:
        # 输入就是 Deezer 链接时数据来自 API 而非页面解析，用它顶替 page_hint，避免误报「页面解析失败」
        page_hint = deezer_data
    title_hint = first(page_hint.get("title")) or first(spotify_data.get("title")) or first(deezer_data.get("title")) or album_name or first(apple_track_album.get("collection_name"))
    artist_hint = first(page_hint.get("artist")) or artist_name.strip() or first(spotify_data.get("artist")) or first(deezer_data.get("artist")) or first(apple_track_album.get("artist"))

    apple_url_country = next((extract_apple_country(url) for url in source_urls if extract_apple_country(url)), "")
    # 默认按链接自带的区；apple_id 分支里查到数据后按实际数据来源区更新（整单切换后可能不再是链接区）
    apple_country = apple_url_country
    try:
        if apple_id:
            picked = itunes_album_by_id(apple_id, apple_url_country, artist_hint)
            apple_data = picked["data"]
            apple_country = picked["country"] or apple_url_country
            # 没有标题就是空壳响应，必须当没查到；否则会被当成成功的 Apple 来源，并挡住其他来源补链接
            if not first(apple_data.get("title")) or (
                artist_hint
                and first(apple_data.get("artist"))
                and first(apple_data.get("artist")).casefold().replace(" ", "") != artist_hint.casefold().replace(" ", "")
                and picked.get("country") != "jp"
            ):
                apple_data = {}
            else:
                if picked.get("country") == "jp" and first(apple_data.get("artist")):
                    artist_hint = first(apple_data.get("artist"))
                if picked["note"]:
                    source_warnings.append({"source": "Apple/iTunes", "warning": picked["note"]})
                sources.append({"name": "Apple/iTunes", "status": "ok", "url": apple_data.get("url") or primary_url, "summary": apple_data})
        elif not title_hint:
            source_warnings.append({"source": "Apple/iTunes", "warning": "未提供专辑名，跳过 Apple 搜索以免引入错误结果"})
        else:
            # 搜索词也要去掉「- Single / - EP」这类后缀，否则 Apple 搜不到
            search_title = TITLE_SUFFIX_RE.sub("", title_hint).strip() or title_hint
            apple_term = " ".join(item for item in [artist_hint, search_title] if item)
            apple_raw = fetch_json(f"https://itunes.apple.com/search?term={quote(apple_term)}&entity=album&limit=15")
            apple_candidates = [normalize_itunes({"results": [item]}) for item in apple_raw.get("results") or [] if item.get("wrapperType") == "collection"] if apple_raw else []
            if artist_hint:
                matching = [item for item in apple_candidates if title_match_key(item.get("title")) == title_match_key(title_hint) and first(item.get("artist")).casefold().replace(" ", "") == artist_hint.casefold().replace(" ", "")]
            else:
                matching = [item for item in apple_candidates if title_match_key(item.get("title")) == title_match_key(title_hint)]
            apple_data = matching[0] if matching else {}
            if not apple_data and artist_hint:
                # 专辑名搜索对重名专辑很弱，改按艺人列专辑再按标题匹配
                for data in itunes_artist_albums(artist_hint):
                    if title_match_key(data.get("title")) == title_match_key(title_hint):
                        apple_data = data
                        source_warnings.append({"source": "Apple/iTunes", "warning": f"专辑名搜索没命中，已改用艺人维度找到 Apple 专辑 {data.get('collection_id')}"})
                        break
            if not apple_data and apple_candidates:
                source_warnings.append({"source": "Apple/iTunes", "warning": f"搜索结果前 15 个专辑没有匹配标题 {title_hint}" + (f" 和艺人 {artist_hint}" if artist_hint else "") + "，已跳过以免引入错误结果"})
            elif not apple_data:
                source_warnings.append({"source": "Apple/iTunes", "warning": "没有找到对应专辑，已使用输入页面和其他来源"})
            else:
                sources.append({"name": "Apple/iTunes", "status": "ok", "url": apple_data.get("url") or primary_url, "summary": apple_data})
    except FetchError as exc:
        source_errors.append({"source": "Apple/iTunes", "error": str(exc)})

    # Apple 有时只返回网页播放器外壳，此时用 iTunes API 的结果补上标题和艺人线索
    if apple_data and not page_hint and apple_id:
        page_hint = apple_data
    if spotify_data and not page_hint and spotify_id:
        page_hint = spotify_data
    if not title_hint:
        title_hint = first(apple_data.get("title"))
    if not artist_hint:
        artist_hint = first(apple_data.get("artist"))

    try:
        if not release_id and not release_group_id:
            for url in source_urls[:4]:
                if "musicbrainz.org" in urlparse(url).netloc.lower():
                    continue
                found = mb_reverse_release_ids(url)
                if found:
                    release_id = found[0]
                    reverse_used = url
                    break
            # 优先用已知条码（Deezer / Spotify UPC）反查 MusicBrainz：
            # 条码是物理/商用发行的绝对唯一识别符，比模糊标题/艺人匹配更准，
            # 尤其能直接匹配到正确的日版 Release，避免匹配到罗马字 Release
            if not release_id:
                barcode_candidate = clean_value(deezer_data.get("upc")) or clean_value(spotify_data.get("upc"))
                if barcode_candidate and barcode_is_plausible(barcode_candidate):
                    try:
                        bc_search = mb_request("release", {"query": f'barcode:"{mb_query_escape(barcode_candidate)}"', "limit": "5", "fmt": "json"})
                        bc_releases = bc_search.get("releases") or []
                        for r in bc_releases:
                            r_title = first(r.get("title"))
                            if not title_hint or title_match_key(r_title) == title_match_key(title_hint):
                                release_id = first(r.get("id"))
                                reverse_used = f"条码 {barcode_candidate} 反查"
                                break
                    except FetchError:
                        pass
        if release_id:
            release = mb_request(f"release/{release_id}", {"inc": "artist-credits+labels+recordings+release-groups+media+url-rels", "fmt": "json"})
            mb_data = normalize_mb_release(release)
        elif release_group_id:
            group = mb_request(f"release-group/{release_group_id}", {"inc": "releases+artist-credits", "fmt": "json"})
            releases = group.get("releases") or []
            if releases:
                release = mb_request(f"release/{releases[0].get('id')}", {"inc": "artist-credits+labels+recordings+release-groups+media+url-rels", "fmt": "json"})
                mb_data = normalize_mb_release(release)
        elif not title_hint:
            source_warnings.append({"source": "MusicBrainz", "warning": "未提供专辑名，跳过 MusicBrainz 搜索以免引入错误结果"})
        else:
            query = f'release:"{mb_query_escape(TITLE_SUFFIX_RE.sub("", title_hint).strip() or title_hint)}"'
            if artist_hint:
                query += f' AND artist:"{mb_query_escape(artist_hint)}"'
            search = mb_request("release", {"query": query, "limit": "15", "fmt": "json"})
            candidates = search.get("releases") or []
            if artist_hint:
                matching = [item for item in candidates if title_match_key(item.get("title")) == title_match_key(title_hint) and artist_hint.casefold().replace(" ", "") in mb_search_artist(item).casefold().replace(" ", "")]
            else:
                matching = [item for item in candidates if title_match_key(item.get("title")) == title_match_key(title_hint) and mb_search_artist(item).strip()]
                if matching:
                    matched_by_title_only = True
                    source_warnings.append({"source": "MusicBrainz", "warning": f"输入页面没有提供艺人，仅按标题「{title_hint}」匹配到发行；请人工确认是否是同一张"})
            selected = matching[0] if matching else {}
            if selected:
                release = mb_request(f"release/{selected.get('id')}", {"inc": "artist-credits+labels+recordings+release-groups+media+url-rels", "fmt": "json"})
                mb_data = normalize_mb_release(release)
        if mb_data:
            # 「反向查询」是拿到 MBID 的途径，不是来源：它指向的商店页本身已经作为
            # 输入链接页面列在 sources 里，再单列一条既重复、名字（MusicBrainz）又和
            # URL（商店页）对不上。只在 summary 里留一句溯源，列表不再多一行。
            mb_summary = dict(mb_data)
            if reverse_used:
                mb_summary["reverse_lookup"] = f"通过链接 {reverse_used} 反查到本发行"
            sources.append({"name": "MusicBrainz", "status": "ok", "url": f"https://musicbrainz.org/release/{mb_data.get('release_mbid')}", "summary": mb_summary})
        elif not release_id and not release_group_id:
            source_warnings.append({"source": "MusicBrainz", "warning": "没有找到对应发行；可先用本资料人工建 Release，再回填 MBID"})
    except FetchError as exc:
        source_errors.append({"source": "MusicBrainz", "error": str(exc)})

    # 通过 Spotify（经 groover.co 代理）补充 UPC / 厂牌 / 曲目，UPC 即条码
    spotify_title = title_hint or first(apple_data.get("title"))
    spotify_artist = artist_hint or first(apple_data.get("artist"))
    spotify_query = "" if spotify_data else " ".join(item for item in [spotify_artist, TITLE_SUFFIX_RE.sub("", spotify_title).strip() or spotify_title] if item).strip()
    if spotify_query:
        try:
            results = spotify_search(spotify_query)
            picked = next((item for item in results if first(item.get("name")).casefold() == spotify_title.casefold() and (not spotify_artist or spotify_artist.casefold().replace(" ", "") in " ".join(first(a.get("name")) for a in item.get("artists") or [] if isinstance(a, dict)).casefold().replace(" ", ""))), {})
            if not picked:
                picked = next((item for item in results if first(item.get("name")).casefold() == spotify_title.casefold()), {})
            if picked:
                spotify_data = spotify_album(first(picked.get("id")))
            else:
                source_warnings.append({"source": "Spotify", "warning": f"没有匹配到「{spotify_query}」的 Spotify 专辑，UPC 与厂牌可能缺失"})
        except FetchError as exc:
            source_warnings.append({"source": "Spotify", "warning": f"UPC / 厂牌补充查询失败：{exc}"})

    store_urls: list[str] = []

    # 只有 Apple / Spotify 链接时用条码反查 Deezer，把 ISRC、imprint 和发行类型补齐
    if not deezer_data and not deezer_id:
        barcode_hint = clean_value(spotify_data.get("upc"))
        if barcode_hint:
            if not barcode_is_plausible(barcode_hint):
                source_warnings.append({"source": "Barcode", "warning": f"条码 {barcode_hint} 不是有效的商品条码（疑似占位值），已跳过 Deezer 反查以免引入无关专辑"})
            else:
                try:
                    deezer_data = deezer_album_by_upc(barcode_hint, title_hint, artist_hint)
                except FetchError as exc:
                    source_warnings.append({"source": "Deezer", "warning": f"条码反查 Deezer 失败：{exc}"})
                if deezer_data:
                    deezer_reverse = f"条码 {barcode_hint}"
                elif barcode_hint:
                    source_warnings.append({"source": "Deezer", "warning": f"条码 {barcode_hint} 在 Deezer 没有反查到与《{title_hint}》相符的专辑，已跳过（避免混入同名或无关发行）"})

    # 曲目单独拉失败时，专辑级字段仍然可用；但必须把原因说出来，
    # 否则「这张碟没有 ISRC」和「Deezer 接口出错」在报告里长得一模一样
    if deezer_data.get("tracks_error"):
        source_warnings.append({"source": "Deezer", "warning": f"{deezer_data['tracks_error']} —— 逐轨 ISRC / 时长可能不完整，可稍后重试或改用其它来源核对"})

    if deezer_data:
        # 「Deezer 反查」和下面的「Deezer」指向同一个 URL，是一条重复行；反查只是
        # 拿到这张专辑的手段，合并成一行，溯源写进 summary。
        deezer_summary = dict(deezer_data)
        if deezer_reverse:
            deezer_summary["reverse_lookup"] = f"通过{deezer_reverse}反查到本专辑"
        sources.append({"name": "Deezer", "status": "ok", "url": deezer_data.get("url") or "", "summary": deezer_summary})

    if spotify_data:
        sources.append({"name": "Spotify", "status": "ok", "url": spotify_data.get("url") or "", "summary": spotify_data})

    # page_summaries 来自用户输入的原始链接（Apple Music / OTOTOY / mora 等），
    # Apple Music 链接的 page summary URL 与 Apple/iTunes API 来源的 URL 通常相同或等价，
    # 不做去重直接 append 会导致同一个链接在 sources 列表里出现两次。
    _existing_source_urls = {normalize_mb_url(item["url"]) for item in sources if item.get("url")}
    for page_summary in page_summaries:
        page_url = page_summary.get("url") or ""
        if page_url and normalize_mb_url(page_url) in _existing_source_urls:
            # 这条页面链接已经被 Apple/iTunes 或其他 API 来源录入，跳过，避免重复
            if page_summary.get("status") != "ok":
                source_warnings.append({"source": page_summary.get("source") or "输入链接页面", "warning": f"页面抓取失败（{page_summary.get('error', '未知原因')}），该来源未参与本次整理，可重试或改用其它链接"})
            continue
        sources.append({"name": page_summary.get("source") or "输入链接页面", "status": page_summary.get("status"), "url": page_url, "summary": page_summary})
        if page_url:
            _existing_source_urls.add(normalize_mb_url(page_url))
        if page_summary.get("status") != "ok":
            source_warnings.append({"source": page_summary.get("source") or "输入链接页面", "warning": f"页面抓取失败（{page_summary.get('error', '未知原因')}），该来源未参与本次整理，可重试或改用其它链接"})

    ok_pages = [item for item in page_summaries if item.get("status") == "ok"]
    page_label = next((clean_value(item.get("label")) for item in ok_pages if clean_value(item.get("label"))), "")
    page_catalog = next((clean_value(item.get("catalog_number")) for item in ok_pages if clean_value(item.get("catalog_number"))), "")
    prefer_native_titles = apple_url_country == "jp" or apple_country == "jp"
    title = choose_release_text(
        "",  # MB 标题严禁回填
        [page_hint.get("title"), apple_data.get("title")],
        [page_hint.get("title"), apple_data.get("title"), spotify_data.get("title"), deezer_data.get("title"), album_name],
        prefer_native=prefer_native_titles,
    )
    artist = choose_release_text(
        "",  # MB 艺人严禁回填
        [page_hint.get("artist"), apple_data.get("artist")],
        [page_hint.get("artist"), apple_data.get("artist"), spotify_data.get("artist"), deezer_data.get("artist")],
        prefer_native=prefer_native_titles,
    )
    primary_tracks = choose_primary_tracks(
        [
            page_hint.get("tracks") or [],
            apple_data.get("tracks") or [],
            deezer_data.get("tracks") or [],
            spotify_data.get("tracks") or [],
        ],
        prefer_native=prefer_native_titles,
    )
    tracks = merge_tracks(primary_tracks, [])  # MB 曲目严禁合并
    isrc_donors = [deezer_data.get("tracks") or [], spotify_data.get("tracks") or [], apple_data.get("tracks") or [], page_hint.get("tracks") or []]
    tracks = fill_missing_isrc(tracks, isrc_donors)
    # 补 ISRC 是按「碟-轨号」对位的：对不上就留空，这是有意的（宁缺勿错），
    # 但得让用户知道「不是没有来源，而是轨号没对上」—— 否则报告里那一片空白看不出原因
    empty_isrc_tracks = [track for track in tracks if not first(track.get("isrc"))]
    donor_slots = {track_slot(track) for donor in isrc_donors for track in donor if first(track.get("isrc"))}
    if empty_isrc_tracks and donor_slots:
        source_warnings.append({
            "source": "ISRC",
            "warning": f"{len(empty_isrc_tracks)} 轨 ISRC 未补齐：来源里有 ISRC，但碟-轨号与当前曲目表没对上，请人工核对后再填（宁可留空，也不猜）",
        })
    # Apple Music 页面 Credits：作曲/作词/制作/表演 —— 版权方侧数据，不依赖 MB，
    # 建一个「MB 里还不存在的 work」时正是靠它挂 relationship。
    # 专辑报告只在链接指向具体曲目（`?i=` 展开页）时才抓得到：专辑页本身不渲染 Credits。
    apple_credits: list[dict[str, Any]] = []
    if apple_track_id:
        credit = collect_apple_credits(primary_url, first(apple_track_album.get("track_name")))
        if credit:
            apple_credits.append(credit)
    # Work relationships：逐轨查询 MusicBrainz 的 work / composer / lyricist 关系。
    # 只查询展示，建库（建 Work、挂关系）由人工在 MusicBrainz 完成。
    work_relations = build_work_relations(tracks, apple_credits)
    # Lyrics URL relationship 候选：MB 只允许白名单站点，给出各站搜索页直达链接
    lyrics_candidates = lyrics_candidates_for_tracks(tracks)
    date = first(page_hint.get("date")) or first(spotify_data.get("date")) or first(apple_data.get("date")) or first(deezer_data.get("date"))
    language, script = language_script(title, tracks, apple_country or apple_url_country)
    is_compilation, compilation_note = likely_compilation(title, [apple_data, deezer_data, spotify_data])
    digital = bool(re.search(r"music\.apple\.com|ototoy|mora|bandcamp|spotify|qobuz|tidal|deezer", " ".join(source_urls), re.I)) or bool(apple_data)
    country = "Worldwide" if digital else first(page_hint.get("country"))
    artwork_candidates = [item for item in [first(apple_data.get("artwork_url")), first(page_hint.get("image"))] if item]
    artwork_barcode = next((barcode_from_artwork(item) for item in artwork_candidates if barcode_from_artwork(item)), "")
    spotify_upc = clean_value(spotify_data.get("upc"))
    deezer_upc = clean_value(deezer_data.get("upc"))
    barcode = deezer_upc or spotify_upc or artwork_barcode
    if deezer_upc:
        source_warnings.append({"source": "Barcode", "warning": f"条码 {deezer_upc} 来自 Deezer 的 UPC，提交前请与发行页面核对"})
    elif spotify_upc:
        source_warnings.append({"source": "Barcode", "warning": f"条码 {spotify_upc} 来自 Spotify 的 UPC，提交前请与发行页面核对"})
    elif artwork_barcode:
        source_warnings.append({"source": "Barcode", "warning": f"条码 {artwork_barcode} 取自 Apple 封面文件名（EAN 校验位合法），提交前请与发行页面核对"})
    url_catalogs = [{"source": urlparse(url).netloc, "url": url, "value": catalog_from_url(url)} for url in [*source_urls, *store_urls]]
    url_catalogs = [item for item in url_catalogs if item["value"]]
    manual_catalog = clean_value(manual_catalog).strip()
    mb_catalog = first(mb_data.get("catalog_number"))
    catalog_number = ""
    catalog_origin = ""
    if manual_catalog:
        catalog_number, catalog_origin = manual_catalog, "manual"
    elif page_catalog:
        catalog_number, catalog_origin = page_catalog, "page"
    elif url_catalogs:
        catalog_number, catalog_origin = url_catalogs[0]["value"], "url"

    if not catalog_number:
        source_warnings.append({"source": "Catalog number", "warning": "链接查询数据没有品番；MusicBrainz 已有数据不回填，可用下方辅助链接找到商店页后贴回来，或直接手工填写"})
    elif catalog_origin == "url":
        source_warnings.append({"source": "Catalog number", "warning": f"品番 {catalog_number} 来自链接地址推断，请与发行页面核对"})
    elif catalog_origin == "manual":
        source_warnings.append({"source": "Catalog number", "warning": f"品番 {catalog_number} 为手工填写，请确认与发行页一致"})
    if page_catalog and mb_catalog and page_catalog.casefold() != mb_catalog.casefold():
        source_warnings.append({"source": "Catalog number", "warning": f"发行页面品番 {page_catalog} 与 MusicBrainz 已有记录的 {mb_catalog} 不一致（MB 仅供参考，报告采用链接数据）"})
    apple_copyright = first(apple_data.get("label"))
    derived_imprint = imprint_from_copyright(apple_copyright)
    spotify_label = clean_value(spotify_data.get("label"))
    deezer_label = clean_value(deezer_data.get("label"))
    label = page_label or deezer_label or spotify_label or derived_imprint or apple_copyright
    if not page_label:
        parts = []
        if deezer_label:
            parts.append(f"Label 取自 Deezer 的 label 字段「{deezer_label}」")
        if spotify_label and spotify_label != deezer_label:
            parts.append(f"Label 取自 Spotify 的 label 字段「{spotify_label}」")
        if derived_imprint:
            parts.append(f"Apple 版权行里可能对应的厂牌是「{derived_imprint}」")
        if apple_copyright:
            parts.append(f"版权方是 {apple_copyright}")
        if parts:
            source_warnings.append({"source": "Label", "warning": "；".join(parts) + "。MusicBrainz 的 Label 字段要填 imprint，请人工确认后填写"})
    artwork_url = first(apple_data.get("artwork_url")) or first(deezer_data.get("image")) or next((first(item.get("image")) for item in page_summaries if first(item.get("image"))), "")
    extra_records = [{"source": item["source"], "url": item["url"], "catalog_number": item["value"]} for item in url_catalogs]
    if artwork_barcode:
        extra_records.append({"source": "Apple 封面文件名", "barcode": artwork_barcode})
    if spotify_data:
        extra_records.append({"source": "Spotify", "url": spotify_data.get("url", ""), "title": spotify_data.get("title", ""), "artist": spotify_data.get("artist", ""), "date": spotify_data.get("date", ""), "label": spotify_label, "barcode": spotify_upc, "track_count": spotify_data.get("track_count", 0)})
    if deezer_data:
        extra_records.append({"source": "Deezer", "url": deezer_data.get("url", ""), "title": deezer_data.get("title", ""), "artist": deezer_data.get("artist", ""), "date": deezer_data.get("date", ""), "label": deezer_label, "barcode": deezer_upc, "track_count": deezer_data.get("track_count", 0), "primary_type": deezer_data.get("primary_type", ""), "record_type": deezer_data.get("record_type", "")})
    if manual_catalog:
        extra_records.append({"source": "手工填写", "catalog_number": manual_catalog})
    lookup_query = search_query_text(" ".join(item for item in [artist, title] if item))
    lookup_links = [
        {"name": "mora 站内", "url": f"https://mora.jp/search/top?keyWord={quote(lookup_query)}"},
        {"name": "OTOTOY 站内", "url": f"https://ototoy.jp/find/?q={quote(lookup_query)}"},
        {"name": "Google 搜 OTOTOY", "url": f"https://www.google.com/search?q={quote(f'site:ototoy.jp {lookup_query}')}"},
        {"name": "Google 搜 mora", "url": f"https://www.google.com/search?q={quote(f'site:mora.jp {lookup_query}')}"},
    ] if lookup_query else []
    known_sites = {site for site, condition in (("Apple Music", bool(apple_id or first(apple_data.get("url")) or first(apple_data.get("collection_id")))), ("Spotify", bool(spotify_data)), ("Deezer", bool(deezer_data)), ("mora", any("mora.jp" in url for url in source_urls)), ("TIDAL", any("tidal.com" in url for url in source_urls)), ("Qobuz", any("qobuz.com" in url for url in source_urls))) if condition}
    discovered_links = discover_platform_links(artist, title, barcode, known_sites, source_warnings)
    for item in discovered_links:
        discovered_site = site_info(item.get("url", ""))[0]
        if discovered_site in {"mora", "TIDAL", "Qobuz"} and normalize_mb_url(item["url"]) not in {normalize_mb_url(src.get("url", "")) for src in sources}:
            sources.append({"name": discovered_site, "status": "ok", "url": item["url"], "summary": {"title": title, "artist": artist, "source": urlparse(item["url"]).netloc}})
    external_links = build_external_links(source_urls, mb_data, spotify_data, deezer_data, discovered_links)
    auto_sites = sorted({item["site"] for item in external_links if first(item.get("source")).startswith("自动发现")})
    if auto_sites:
        source_warnings.append({"source": "External links", "warning": f"下面来自 {'、'.join(auto_sites)} 的链接是按条码或标题自动检索到的（MusicBrainz 与输入链接都没给），提交前请打开确认是同一张发行"})
    apple_country = apple_country or apple_url_country
    external_links = add_derived_external_links(external_links, apple_id or first(apple_data.get("collection_id")), apple_country, source_urls, first(apple_data.get("url")))
    external_platform_search = platform_search_links(" ".join(item for item in [artist, title] if item), external_links)
    flaky_search_sites = platform_search_notes(external_platform_search)
    source_comparison = comparable_sources(apple_data, mb_data, page_summaries, extra_records)

    # Release Group 候选：提取额外的候选标题（如单曲同名主打歌名、曲目列表中与 title 不同的标题）
    clean_title = TITLE_SUFFIX_RE.sub("", first(title)).strip() or first(title)
    extra_titles: list[str] = []
    for t in tracks:
        t_title = clean_value(t.get("title"))
        if t_title and t_title not in extra_titles and t_title != clean_title:
            extra_titles.append(t_title)
    if first(apple_data.get("title")) and first(apple_data.get("title")) != title and first(apple_data.get("title")) not in extra_titles:
        extra_titles.append(first(apple_data.get("title")))

    release_group_candidates = [] if first(mb_data.get("release_group_mbid")) else mb_release_group_candidates(title, artist, extra_titles=extra_titles)

    # 查重：MusicBrainz 里是否已有对应发行？（通过条码、命中 RG 候选或曲目/艺人关联反查）
    rg_ids_for_dup = [first(mb_data.get("release_group_mbid"))] if first(mb_data.get("release_group_mbid")) else [item["mbid"] for item in release_group_candidates if item.get("mbid")]
    duplicates = mb_duplicate_releases(
        barcode=barcode,
        known_release_id=first(mb_data.get("release_mbid")),
        release_group_ids=rg_ids_for_dup,
        title=title,
        artist=artist,
        extra_titles=extra_titles,
    )
    if reverse_used and first(mb_data.get("release_mbid")):
        duplicates.insert(0, {
            "release_mbid": first(mb_data.get("release_mbid")),
            "title": first(mb_data.get("title")),
            "artist": first(mb_data.get("artist")),
            "date": first(mb_data.get("date")),
            "country": first(mb_data.get("country")),
            "barcode": first(mb_data.get("barcode")),
            "track_count": mb_data.get("track_count") or 0,
            "release_group_mbid": first(mb_data.get("release_group_mbid")),
            "match_reason": "反向链接命中",
            "linked_sites": sorted({site_info(item.get("url", ""))[0] for item in mb_data.get("external_urls") or [] if site_info(item.get("url", ""))[0]}),
            "url": f"https://musicbrainz.org/release/{mb_data.get('release_mbid')}",
        })
    seen_releases: set[str] = set()
    duplicates = [item for item in duplicates if not (item["release_mbid"] in seen_releases or seen_releases.add(item["release_mbid"]))]
    # 只比较我们能识别出平台名的那几条链接，避免把裸域名当成平台
    our_sites = sorted({site for item in external_links if (site := site_info(item["url"])[0])})
    for duplicate in duplicates:
        duplicate["missing_sites"] = [site for site in our_sites if site not in duplicate["linked_sites"]]
    if duplicates:
        dup_urls = "、".join(item["url"] for item in duplicates)
        if barcode:
            source_warnings.append({"source": "Duplicate", "warning": f"MusicBrainz 里已经有同一个条码（{barcode}）的发行，先确认是不是同一张：{dup_urls}。若是同一张，请去那张发行上补链接与信息，不要重复建。"})
        else:
            barcodes_info = " / ".join(filter(None, [item.get("barcode") for item in duplicates]))
            barcode_hint = f"（MB 记录条码：{barcodes_info}）" if barcodes_info else ""
            source_warnings.append({"source": "Duplicate", "warning": f"MusicBrainz 里已存在此作品的关联发行{barcode_hint}：{dup_urls}。先确认是不是同一张；若是同一张，请在该发行上补充链接与元数据，避免重复创建。"})

    # 发行事件只用链接查询数据；MB 已有 Release events 严禁回填。
    sampled, sampled_count = deezer_available_countries(deezer_data.get("tracks") or []) if deezer_data else ([], 0)
    if sampled:
        release_events = {
            "mode": "countries",
            "date": date,
            "countries": [{"code": code, "name": "", "date": date} for code in sampled],
            "source": f"Deezer 抽样 {sampled_count}/{len(deezer_data.get('tracks') or [])} 轨",
            "note": "Deezer 只在单曲接口给可用地区，这里的国家是抽样并集，提交前请与发行页核对。",
        }
        source_warnings.append({"source": "Release events", "warning": f"发行地区来自 Deezer 单曲接口的抽样（{sampled_count} 轨），逐轨可用地区不完全一致时要以发行页为准"})
    elif digital:
        release_events = {
            "mode": "worldwide",
            "date": date,
            "countries": [{"code": "XW", "name": "[Worldwide]", "date": date}],
            "source": "推断：数字发行",
            "note": "没查到逐国可用性；数字发行通常填 [Worldwide]，多国差异需人工确认。",
        }
    else:
        release_events = {"mode": "unknown", "date": date, "countries": [], "source": "", "note": "没有查到发行事件，请人工补齐。"}

    # 艺人解析只给 MB 候选提示；已有 MB 发行的艺人 MBID 严禁回填报告字段。
    known_artist_mbids: dict[str, str] = {}
    artist_credits: list[dict[str, Any]] = [
        {"name": name, "mbid": mbid, "scope": "release" if name == artist else "track", "track": "", "source": "MusicBrainz", "candidates": []}
        for name, mbid in known_artist_mbids.items()
    ]
    pending_artists: list[tuple[str, str, str]] = []
    if artist and artist not in known_artist_mbids:
        pending_artists.append((artist, "release", ""))
    for track in tracks:
        name = first(track.get("artist"))
        if not name or name in known_artist_mbids or any(item[0] == name for item in pending_artists):
            continue
        pending_artists.append((name, "track", f"{first(track.get('disc')) or '1'}-{first(track.get('number'))}"))
        if len(pending_artists) >= 3:
            break
    for name, scope, slot in pending_artists[:3]:
        # 多艺人 credit（A & B / feat.）不能整体当一个艺人解析，否则会把 MBID 填错成主艺人
        joint = multi_credit_name(name)
        candidates = [] if joint else mb_artist_candidates(name)
        artist_credits.append({
            "name": name,
            "mbid": first((candidates[0] if candidates else {}).get("mbid")),
            "scope": scope,
            "track": slot,
            "source": "多艺人 credit：请拆成多个 Artist 逐个填 MBID，不要整体新建一个艺人" if joint else ("MB 艺人检索（需确认）" if candidates else ""),
            "candidates": candidates,
        })

    cover_sources: list[dict[str, str]] = []
    if first(apple_data.get("artwork_url")):
        cover_sources.append({"site": "Apple Music", "url": first(apple_data.get("artwork_url")), "note": "Apple 原图（4000×4000）"})
    if first(deezer_data.get("image")):
        cover_sources.append({"site": "Deezer", "url": first(deezer_data.get("image")), "note": "Deezer 原图（1400×1400）"})
    page_cover = next((first(item.get("image")) for item in page_summaries if first(item.get("image"))), "")
    if page_cover and page_cover not in {item["url"] for item in cover_sources}:
        cover_sources.append({"site": urlparse(page_cover).netloc, "url": page_cover, "note": "输入页面提供的封面"})
    cover_upload_url = f"https://musicbrainz.org/release/{first(mb_data.get('release_mbid'))}/add-cover-art" if first(mb_data.get("release_mbid")) else ""

    # Annotation 草稿：版权行 + 可用地区，可直接粘进发行注释
    copyright_lines: list[str] = []
    for line in [apple_copyright, *(spotify_data.get("copyrights") or [])]:
        text = first(line).strip()
        if text and text not in copyright_lines:
            copyright_lines.append(text)
    annotation_available = ""
    if release_events.get("countries"):
        annotation_available = f"== Countries where available ==\nSource: {release_events.get('source') or '未确认'} · As of {time.strftime('%Y-%m-%d')}.\n" + "".join(
            f"\n    * {country.get('name') or country.get('code')}" + (f" ({first(country.get('code')).casefold()})" if country.get("name") and first(country.get("code")) else "")
            for country in release_events["countries"]
        )
    annotation_copyright = "\n".join(line if line.startswith(("℗", "©")) else f"℗/© {line}" for line in copyright_lines)
    annotation = {
        "copyright": annotation_copyright,
        "available": annotation_available,
        "combined": "\n\n".join(part for part in [annotation_copyright, annotation_available] if part),
    }

    catalog_candidates = []
    if not catalog_number:
        for value, name in ((deezer_upc, "Deezer UPC"), (spotify_upc, "Spotify UPC")):
            if not value or value in {item["value"] for item in catalog_candidates}:
                continue
            catalog_candidates.append({"value": value, "source": name, "note": "mora 等商店对纯数字发行会把 UPC 直接当品番；去商店页确认显示的是同一个号后即可采用"})
    missing_fields = []
    if not catalog_number:
        hint = "补充 mora / OTOTOY 链接，或用下方辅助链接找到后贴回，也可手工填写"
        if catalog_candidates:
            hint = f"公开来源没有品番；本张的 UPC 是 {catalog_candidates[0]['value']}，mora 等商店常直接用它当品番，确认后可用下方候选一键填入"
        missing_fields.append({"field": "Catalog number", "hint": hint})
    if not barcode:
        missing_fields.append({"field": "Barcode", "hint": "查不到就勾选「无条码」，不要编造"})
    if not first(mb_data.get("release_mbid")):
        missing_fields.append({"field": "Release MBID", "hint": "MusicBrainz 里还没有这张发行，需要先人工建 Release"})
    if not page_label and not derived_imprint and not spotify_label:
        missing_fields.append({"field": "Label / imprint", "hint": "平台只给了版权方，厂牌（imprint）需要人工确认"})
    if work_relations["items"]:
        if work_relations["failed"] or work_relations["limited"]:
            work_tail = f"{work_relations['failed']} 首查询失败、{work_relations['limited']} 首超出查询预算未查，请在 MusicBrainz 页面人工确认。"
        elif work_relations.get("apple_credits"):
            work_tail = "另有 Apple 页面 Credits 可交叉核对。"
        else:
            # 不能无条件写「另有 Apple 页面 Credits」：专辑链接没指向具体曲目（无 ?i=）时根本没抓到
            work_tail = "本次没有抓到 Apple 页面 Credits，词曲 / 制作信息请从官方页面人工补齐。"
        work_review_reason = (
            f"已自动查询 {work_relations['query_count']} 首曲目，找到 {work_relations['work_count']} 个 work / {work_relations['relation_count']} 条关系，人工核对后挂载；"
            + work_tail
        )
    elif work_relations.get("apple_credits"):
        work_review_reason = "MB 尚无此曲目的 work/recording：下列 Apple Music Credits（作曲/作词/制作/表演）可直接作为新建 Work 与 Recording 关系挂载的依据，挂载前人工核对。"
    else:
        work_review_reason = "自动查询到的 credits 需要挂到正确的 Work 或 Recording。"
    work_edit_note = f"Work/recording credit follow-up for {title}.\n\nUse only credits confirmed by the linked official or authorized source. Leave ISWC and collecting-society IDs blank when they cannot be verified."
    if work_relations["markdown"]:
        work_edit_note += "\n\n" + work_relations["markdown"]
    # 只要任意一个主要来源（Apple / Deezer / Spotify / MB）成功抓取到了数据，就不应判定 page_hint 缺失
    if not page_hint:
        for candidate_src in (apple_data, deezer_data, spotify_data):
            if candidate_src and (candidate_src.get("title") or candidate_src.get("artist") or candidate_src.get("tracks")):
                page_hint = candidate_src
                break

    status_value, status_source = derive_status(source_urls)
    report = {
        "input": {"album_name": album_name, "url": primary_url, "urls": source_urls, "apple_id": apple_id, "deezer_id": deezer_id, "musicbrainz_release_id": release_id, "musicbrainz_release_group_id": release_group_id},
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "confidence": {
            "overall": "low" if (source_errors or matched_by_title_only or not page_hint) else ("high" if (first(mb_data.get("release_mbid")) or duplicates) else "medium"),
            "notes": (
                ["自动整理结果必须以发行页面、封面和官方 credits 人工核对后再提交 MusicBrainz。", compilation_note]
                + (["本次 MusicBrainz 匹配只用了标题，未使用艺人，存在同名误配风险。"] if matched_by_title_only else [])
                + (["输入链接页面未能成功解析，关键字段可能缺失，建议重试或补充其它来源链接。"] if not page_hint else [])
                + (["MusicBrainz 中已检索到高度匹配的已有发行，建议优先核验并复用已有条目。"] if duplicates else [])
            ),
        },
        "release": {
            "title": title,
            "artist": artist,
            "artist_mbid": "",
            "release_group": title,
            "primary_type": first(deezer_data.get("primary_type")) or first(page_hint.get("primary_type")) or "Album",
            "secondary_types": ["Compilation"] if is_compilation else [],
            "status": status_value,
            "status_source": status_source,
            "language": language,
            "script": script,
            "date": date,
            "country": country,
            "label": label,
            "catalog_number": catalog_number,
            "barcode": barcode,
            "barcode_status": "取自链接查询数据，提交前请核对" if barcode else "未确认：不要编造，留空或勾选无条码",
            "packaging": "None" if digital else "",
            "format": "Digital Media" if digital else first(page_hint.get("format")),
            "cover_art_url": artwork_url,
            "cover_sources": cover_sources,
            "cover_upload_url": cover_upload_url,
            "musicbrainz_release_mbid": first(mb_data.get("release_mbid")),
            "musicbrainz_release_group_mbid": first(mb_data.get("release_group_mbid")),
        },
        "tracks": tracks,
        "work_relations": work_relations,
        "lyrics_candidates": lyrics_candidates,
        "sources": sources,
        "missing_fields": missing_fields,
        "duplicates": duplicates,
        "release_events": release_events,
        "annotation": annotation,
        "artist_credits": artist_credits,
        "release_group_candidates": release_group_candidates,
        "catalog_candidates": catalog_candidates,
        "external_links": external_links,
        "external_platform_search": external_platform_search,
        "external_platform_search_note": (
            f"{'、'.join(flaky_search_sites)} 的搜索页有防爬验证（可能显示 Access Denied 或人机校验），"
            "看到报错页刷新一次或换个网络再试，地址格式没问题。"
            if flaky_search_sites else ""
        ),
        "lookup_links": lookup_links,
        "source_comparison": source_comparison,
        "source_errors": source_errors,
        "source_warnings": source_warnings,
        "manual_review": [
            {"key": "artist_kind", "label": "确认是否应使用 Various Artists", "reason": "有明确主打艺人时通常不要误用 VA。"},
            {"key": "label_imprint", "label": "确认 Label 是 imprint 而非版权公司", "reason": "平台显示的版权方不一定等于 MusicBrainz 的厂牌字段。"},
            {"key": "artist_credits", "label": "逐轨检查 feat. / artist credit", "reason": "feat. 应放 Artist Credit，不要写入曲名；不要误改全专辑。"},
            {"key": "recordings", "label": "逐轨确认是否复用已有 Recording", "reason": "同艺人、同标题、时长吻合才复用；拿不准宁可新建。"},
            {"key": "works", "label": "补 Work、作词/作曲和制作关系", "reason": work_review_reason},
            {"key": "iswc", "label": "ISWC / 著作权登记号", "reason": "查不到就留空，不要从别的歌曲复制。"},
            {"key": "cover", "label": "确认封面是该数字发行的原图", "reason": "禁止 AI 放大、裁剪、加水印或使用粉丝制作图。"},
        ],
        "edit_notes": {
            "release": f"Digital release preparation for {title} by {artist}.\n\nSources:\n" + "\n".join(f"- {item.get('url')}" for item in sources if item.get("url")),
            "work": work_edit_note,
            "cover": f"Front cover taken from the release's own digital artwork source (unmodified):\n{artwork_url}" if artwork_url else "Front cover source still needs to be confirmed.",
        },
        "api_notes": [
            "MusicBrainz read API requires a meaningful User-Agent and should be throttled to no more than one request per second per application.",
            "This tool only prepares data; it does not submit edits to MusicBrainz.",
            *([] if not work_relations["query_count"] else [f"Work relationships: queried {work_relations['query_count']} recordings ({work_relations['failed']} failed, {work_relations['limited']} over budget). Read-only; manual MB editing required."]),
            *([cache_hit_note()] if cache_hit_note() else []),
        ],
    }
    return report


