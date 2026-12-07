import os

lines = {
    'samples/apache_sample.log': [
        '192.168.1.10 - alice [06/Dec/2026:10:00:01 -0600] "GET /index.html HTTP/1.1" 200 1024',
        '10.0.0.5 - - [06/Dec/2026:10:00:02 -0600] "POST /login HTTP/1.1" 302 0',
        '172.16.0.3 - bob [06/Dec/2026:10:00:03 -0600] "GET /admin/ HTTP/1.1" 403 512',
        '192.168.1.10 - alice [06/Dec/2026:10:00:04 -0600] "GET /dashboard HTTP/1.1" 200 4096',
        '10.0.0.99 - - [06/Dec/2026:10:00:05 -0600] "GET /nonexistent HTTP/1.1" 404 256',
    ],
    'samples/nginx_sample.log': [
        '203.0.113.1 - - [06/Dec/2026:10:01:00 -0600] "GET /api/tours HTTP/1.1" 200 2048',
        '203.0.113.2 - - [06/Dec/2026:10:01:01 -0600] "GET /static/map.js HTTP/1.1" 304 -',
        '198.51.100.7 - - [06/Dec/2026:10:01:02 -0600] "DELETE /api/user/5 HTTP/1.1" 401 128',
        '203.0.113.1 - - [06/Dec/2026:10:01:03 -0600] "PUT /api/tours/12 HTTP/1.1" 200 512',
        '10.10.10.1 - - [06/Dec/2026:10:01:04 -0600] "GET /health HTTP/1.1" 200 64',
    ],
    'samples/django_sample.log': [
        '[2026-12-06 10:02:00] "GET /api/v1/routes/ HTTP/1.1" 200 3072',
        '[2026-12-06 10:02:01] "POST /api/v1/auth/login/ HTTP/1.1" 200 512',
        '[2026-12-06 10:02:02] "GET /api/v1/places/?city=CDMX HTTP/1.1" 200 8192',
        '[2026-12-06 10:02:03] "DELETE /api/v1/routes/7/ HTTP/1.1" 403 128',
        '[2026-12-06 10:02:04] "GET /api/v1/unknown/ HTTP/1.1" 404 64',
    ],
    'samples/fastapi_sample.log': [
        'INFO:     192.168.0.10:45001 - "GET /api/v2/items HTTP/1.1" 200 OK',
        'INFO:     192.168.0.11:45002 - "POST /api/v2/items HTTP/1.1" 201 OK',
        'INFO:     192.168.0.10:45003 - "GET /api/v2/items/99 HTTP/1.1" 404 OK',
        'INFO:     10.0.0.1:45004 - "PUT /api/v2/items/5 HTTP/1.1" 200 OK',
        'INFO:     10.0.0.2:45005 - "DELETE /api/v2/items/5 HTTP/1.1" 204 OK',
    ],
}

for path, content in lines.items():
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        f.write('\n'.join(content) + '\n')
    print('OK:', path)