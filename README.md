# РГР «Безпека програмного забезпечення» – аудит Vulnerable Flask App

Матвійчук М. В., ІП-34, варіант 10, профіль «ін'єкції та XSS».
Ціль аудиту – [we45/Vulnerable-Flask-App](https://github.com/we45/Vulnerable-Flask-App),
коміт `b6a4f97`, імпортований у `target/` без змін.

> Застосунок навмисно вразливий. Запускати лише в цьому стенді. Порт публікується
> тільки на 127.0.0.1, сам застосунок не має виходу в зовнішню мережу.
> Усі дані синтетичні.

## Склад

| Шлях | Призначення |
|---|---|
| `target/` | ціль аудиту; на етапі 4 тут вносяться виправлення |
| `proxy/` | nginx, єдина точка доступу до стенда з хоста |
| `docker-compose.yml` | стенд: `proxy`, `vulnapp` |
| `threat_model/` | DFD, матриця STRIDE за елементами, оцінки CVSS, реєстр ризиків |

Мережа `isolated` має `internal: true`: `vulnapp` не має маршруту назовні.
Хост бачить застосунок лише через `proxy`, підключений до обох мереж.

## Стенд

```bash
cp .env.example .env
docker compose up -d --build
docker compose ps
curl -s http://127.0.0.1:8080/ | head -20
docker compose down
```

## Модель загроз

```bash
cd threat_model && python3 scoring.py
```
