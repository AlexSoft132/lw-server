# lw-server

Сервер для плат Light Watcher: реєстрація, стан («я жива»), віддалені налаштування, оновлення прошивки.
Без зовнішніх залежностей (Python 3.10+, SQLite). Два окремі порти: API для плат і панель адміністратора.

* API (`api_port`, за замовчуванням 8701): `/v1/register`, `/v1/heartbeat`, `/v1/ack`, `/fw/<chip>/<version>.bin`
* Панель (`panel_port`, 8702): вхід паролем + TOTP, список плат, команди, прошивки
* Віддалено можна міняти лише налаштування зі списку `SETTINGS` у `server.py`. Токен Telegram, Chat ID, Wi-Fi і паролі там навмисно відсутні.

Установка: `sh deploy/install.sh` (від root), далі `set-admin`. Тести: `python3 tests/test_server.py`.
Проксі HTTPS (Apache/nginx) має віддавати `api_host` на `api_port`, а `panel_host` на `panel_port`.
