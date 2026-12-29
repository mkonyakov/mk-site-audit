# mk-site-audit

Быстрая консольная утилита на стандартной библиотеке Python (**0 сторонних зависимостей**) для первичного технического, SEO и security-аудита сайтов.

Сделано для быстрой диагностики сайтов малого бизнеса перед переделкой или ускорением.

## Что проверяет

- **Скорость и вес:** время ответа сервера (TTFB), размер HTML-документа, количество сторонних скриптов.
- **SSL и HTTPS:** валидность сертификата и количество дней до истечения.
- **SEO и мессенджеры:** `<title>`, `<meta name="description">`, `viewport`, `canonical`, `og:image` (превью ссылок в Telegram), количество `<h1>`, наличие `alt` у изображений, доступность `robots.txt` и `sitemap.xml`.
- **Контакты:** валидация ссылок `tel:` и `mailto:`.
- **Заголовки безопасности (InfoSec):** `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`.

## Использование

Требуется только Python 3.10+ (`pip install` не нужен):

```bash
python audit.py https://mkonyakov.ru
```

Вывод в JSON:

```bash
python audit.py https://mkonyakov.ru --json
```

Сохранение отчёта в Markdown:

```bash
python audit.py https://mkonyakov.ru --md report.md
```

## Автор

**Коньяков Матвей Андреевич** · [mkonyakov.ru](https://mkonyakov.ru/) · Telegram [@mkonyakov](https://t.me/mkonyakov)

## Лицензия

MIT
