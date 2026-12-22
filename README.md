# DNS Warmup for AdGuard Home (VPS)

Установка / обновление (генерирует токен доступа к панели, показывает его один раз):
`curl -fsSL https://raw.githubusercontent.com/lexslim-coder/dns-warmup/main/install.sh | sudo bash`

`curl -fsSL https://raw.githubusercontent.com/lexslim-coder/dns-warmup/main/install.sh | sudo bash -s -- --host <IP_СЕРВЕРА> --port 8088`

Флаги:
- `--no-auth` — отключить авторизацию по токену (не рекомендуется; панель доступна любому в сети)
- `--max-domains N`, `--querylog PATH`, `--branch NAME`

Токен: печатается при установке, хранится в `AUTH_TOKEN` в `/opt/dns-warmup/dns_warmup_vps.py`.
Веб-панель запросит его при первом открытии (сохраняет в localStorage). Для `/api/*`
токен передаётся заголовком `X-Auth-Token` или параметром `?token=`.
Сервис работает под отдельным пользователем `dns-warmup` (read-доступ к querylog через ACL,
доступ к `/opt/dns-warmup` только запись db/state/логов).

Удаление:
`curl -fsSL https://raw.githubusercontent.com/lexslim-coder/dns-warmup/main/install.sh | sudo bash -s -- --uninstall`
