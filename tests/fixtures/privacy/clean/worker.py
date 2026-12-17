import os


def fetch_page(page_token: str, cache_key: str) -> dict:
    api_key = os.getenv("SERVICE_API_KEY")
    return {
        "page_token": page_token,
        "cache_key": cache_key,
        "has_key": bool(api_key),
    }
