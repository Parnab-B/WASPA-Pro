from waspa.config import Settings
from waspa.discovery import (
    discover_endpoints,
    discover_forms,
    discover_json_parameters,
    discover_path_parameters,
    discover_query_parameters,
    parse_openapi_document,
    parse_robots_and_sitemap,
)


def make_settings():
    return Settings(frozenset({"localhost"}), "", "./data/test.db", 5, 0, 10, 10, 100000, "test", [])


def test_query_parameters_preserve_repeated_values():
    items = discover_query_parameters("https://localhost/?id=1&tag=python&tag=security")
    assert {x.name for x in items} == {"id", "tag"}
    tag = next(x for x in items if x.name == "tag")
    assert tag.values == ["python", "security"]
    assert tag.value == "python, security"
    assert next(x for x in items if x.name == "id").value_type == "integer"


def test_forms_get_post_multipart_and_sensitive_redaction():
    html = """
    <label for="searchBox">Search catalog</label>
    <form method="GET" action="/find"><input id="searchBox" name="q" type="search" required>
    <textarea name="notes"></textarea><select name="category"><option value="all" selected>All</option></select></form>
    <form method="POST" enctype="multipart/form-data" action="/upload">
      <input name="password" type="password" value="secret123">
      <input name="avatar" type="file">
    </form>
    """
    items = discover_forms("http://localhost/page", html)
    q = next(x for x in items if x.name == "q")
    assert q.method == "GET"
    assert q.required is True
    assert q.label == "Search catalog"

    pw = next(x for x in items if x.name == "password")
    assert pw.sensitive_hint is True
    assert pw.value is None  # secrets must not be persisted
    assert pw.location == "multipart"


def test_json_nested_parameter_discovery():
    payload = '{"user_id": 105, "search": "security", "user": {"role": "viewer", "token": "abc"}, "tags": ["a"]}'
    items = discover_json_parameters("http://localhost/api/search", payload, method="POST")
    names = {x.name: x for x in items}
    assert names["user_id"].value_type == "integer"
    assert names["user.role"].value_type == "string"
    assert names["user.token"].sensitive_hint is True
    assert names["user.token"].value is None


def test_path_parameter_inference():
    items = discover_path_parameters("http://localhost/orders/42/items")
    assert len(items) == 1
    assert items[0].inferred is True
    assert items[0].name == "orders_id"


def test_endpoint_discovery_dedup_preserves_methods_and_stays_in_scope():
    html = """
    <a href="/inside?a=1">ok</a>
    <a href="/inside?a=2">dup_shape</a>
    <a href="/items?page=2" rel="next">next</a>
    <a href="https://elsewhere.test/out">out</a>
    <form method="POST" action="/inside"><input name="x"></form>
    <script>fetch('/api/orders')</script>
    """
    found = discover_endpoints("http://localhost/", html, make_settings())
    assert all("localhost" in x.endpoint for x in found)
    # GET /inside?a=* and POST /inside are distinct meaningful methods
    assert any(x.endpoint == "http://localhost/inside" and x.method == "POST" for x in found)
    assert any(x.source == "pagination" for x in found)
    assert any(x.endpoint == "http://localhost/api/orders" for x in found)


def test_openapi_and_robots_discovery():
    spec = """{
      "openapi": "3.0.0",
      "paths": {
        "/api/users": {
          "get": {"parameters": [{"name": "role", "in": "query", "schema": {"type": "string"}}]},
          "post": {"requestBody": {"content": {"application/json": {"schema": {"properties": {"price": {"type": "number"}}}}}}}
        }
      }
    }"""
    eps, params = parse_openapi_document("http://localhost/", spec, make_settings())
    assert len(eps) == 2
    assert {p.name for p in params} == {"role", "price"}

    robots = "User-agent: *\nDisallow: /admin\nSitemap: /sitemap.xml\n"
    r_eps = parse_robots_and_sitemap("http://localhost/robots.txt", robots, "robots", make_settings())
    assert any(ep.endpoint == "http://localhost/admin" for ep in r_eps)
