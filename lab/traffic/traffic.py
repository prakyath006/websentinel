"""Benign Juice Shop traffic generator: one simulated shopper per container."""

from __future__ import annotations

import logging
import os
import random
import time
import uuid
from urllib.parse import urlparse

import requests

ALLOWED_HOSTS = {"nginx"}  # lab reverse proxy only
NORMAL_TERMS = ["apple", "juice", "banana", "lemon"]
TRICKY_TERMS = [
    "O'Neil",
    "rock & roll",
    "<3 juice",
    "select juice",
    "apple; banana",
    "100% orange",
    "C:\\recipes",
]
UA_TEMPLATE = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/{v}.0.0.0 Safari/537.36"
)

log = logging.getLogger("traffic")


class Shopper:
    """A simulated user that registers, logs in and browses the shop."""

    def __init__(
        self, base: str, user_id: str, min_delay: float, max_delay: float
    ) -> None:
        self.base = base.rstrip("/")
        self.min_delay, self.max_delay = min_delay, max_delay
        self.email = f"shopper{user_id}-{uuid.uuid4().hex[:6]}@lab.test"
        self.password = f"Pw!{uuid.uuid4().hex[:10]}"
        self.http = requests.Session()
        ver = 120 + (int(user_id) if user_id.isdigit() else 0)
        self.http.headers["User-Agent"] = UA_TEMPLATE.format(v=ver)
        self.token: str | None = None
        self.basket_id: int | None = None
        self.product_ids: list[int] = [1]

    def _req(self, method: str, path: str, **kw: object) -> requests.Response | None:
        try:
            r = self.http.request(method, self.base + path, timeout=15, **kw)  # type: ignore[arg-type]
            log.info("%s %s -> %s", method, path, r.status_code)
            return r
        except requests.RequestException as exc:
            log.warning("%s %s failed: %s", method, path, exc)
            return None

    def pause(self) -> None:
        time.sleep(random.uniform(self.min_delay, self.max_delay))

    def register(self) -> None:
        """Create this user's account (Juice Shop POST /api/Users)."""
        self._req(
            "POST",
            "/api/Users",
            json={
                "email": self.email,
                "password": self.password,
                "passwordRepeat": self.password,
                "securityQuestion": {"id": 1},
                "securityAnswer": "blue",
            },
        )

    def login(self) -> None:
        """Log in; ~10% of the time fail once with a wrong password first."""
        if random.random() < 0.10:
            self._req(
                "POST",
                "/rest/user/login",
                json={"email": self.email, "password": self.password + "x"},
            )
            self.pause()
        r = self._req(
            "POST",
            "/rest/user/login",
            json={"email": self.email, "password": self.password},
        )
        if r is not None and r.ok:
            auth = r.json().get("authentication", {})
            self.token, self.basket_id = auth.get("token"), auth.get("bid")
            self.http.headers["Authorization"] = f"Bearer {self.token}"

    def browse(self) -> None:
        r = self._req("GET", "/api/Products")
        if r is not None and r.ok:
            self.product_ids = [p["id"] for p in r.json().get("data", [])] or [1]

    def product(self) -> None:
        self._req("GET", f"/api/Products/{random.choice(self.product_ids)}")

    def search(self) -> None:
        term = random.choice(TRICKY_TERMS if random.random() < 0.10 else NORMAL_TERMS)
        self._req("GET", "/rest/products/search", params={"q": term})

    def reviews(self) -> None:
        self._req("GET", f"/rest/products/{random.choice(self.product_ids)}/reviews")

    def add_to_basket(self) -> None:
        if self.basket_id is None:
            return self.login()
        self._req(
            "POST",
            "/api/BasketItems",
            json={
                "ProductId": random.choice(self.product_ids),
                "BasketId": str(self.basket_id),
                "quantity": 1,
            },
        )

    def run(self, minutes: float) -> None:
        self.register()
        self.pause()
        self.login()
        actions = [
            self.browse,
            self.product,
            self.search,
            self.search,
            self.reviews,
            self.add_to_basket,
        ]
        end = time.monotonic() + minutes * 60
        while time.monotonic() < end:
            try:
                random.choice(actions)()
            except Exception:  # loop must never die
                log.exception("action failed")
            self.pause()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    target = os.environ.get("TARGET_URL", "http://nginx")
    host = urlparse(target).hostname
    if host not in ALLOWED_HOSTS:
        raise SystemExit(f"Refusing to run: {target!r} is not the lab nginx host")
    Shopper(
        target,
        os.environ.get("USER_ID", "0"),
        float(os.environ.get("MIN_DELAY", "1")),
        float(os.environ.get("MAX_DELAY", "8")),
    ).run(float(os.environ.get("DURATION_MINUTES", "30")))


if __name__ == "__main__":
    main()
