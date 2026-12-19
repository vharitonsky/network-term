# network-term

Браузерний симулятор мережевих утиліт (`ip`, згодом `ping`, `traceroute`, `nmap`…) для практичних занять курсу «Мережеві технології та протоколи». Справжньої ОС немає: вивід обчислюється з моделі мережі, описаної структурою даних. Повна специфікація: [SPEC.md](SPEC.md).

## Склад

| Тека | Що там |
|---|---|
| `engine/` | ядро без DOM, спільне для браузера і Node: `ip.js` (адреси), `model.js` (мережа, маршрути, ARP), `packet.js` (шлях пакета), `shell.js`, `cmd_net.js`, `cmd_sys.js` (команди), `man.js` (довідка), `validate.js` (перевірка сценарію), `schema.json` (підказки редактора) |
| `ui/` | сторінка заняття: термінал, бічна довідка, вкладки «Схема» і «Звіт» (`term.js`, `term.css`) |
| `dev/` | лише для розробки: `phone.html` показує сторінку в рамках телефонів |
| `lesson/` | тестове заняття: шаблон `network.yaml`, файли `files/`, генератор `gen.py`; результат у `site/t/<id>/`, ключі в `keys/` (не в git) |
| `test/` | модульні тести (`node --test`) |

## Команди

```sh
npm test                                   # тести ядра (Node 20+)
uv run lesson/gen.py --id demo --n 7       # сценарій студента + ключ, одразу з перевіркою
uv run lesson/gen.py --roster roster.csv   # для групи, рядки: id,N
node engine/validate.js lesson/site/t/demo/scenario.json
```

Спробувати шел у Node:

```sh
node -e 'import("./engine/index.js").then(({Shell})=>{const s=new Shell(JSON.parse(require("fs").readFileSync("lesson/site/t/demo/scenario.json")),{node:"r1"});console.log(s.exec("ip r").out)})'
```

## Перегляд сторінки

```sh
python3 -m http.server 8765        # з кореня репозиторію
```

- заняття: http://127.0.0.1:8765/lesson/site/?id=demo
- як на телефоні (дві рамки 360 і 390 px): http://127.0.0.1:8765/dev/phone.html
- з телефона в тій самій Wi-Fi: `python3 -m http.server 8765 --bind 0.0.0.0` і адреса комп'ютера замість 127.0.0.1

Стан сторінки (журнал команд і відповіді) зберігається в `localStorage` браузера; після перезавантаження мережа відновлюється повторним виконанням журналу. Скинути: вкладка «Звіт», «Почати мережу спочатку».

## Сайт (GitHub Pages)

Pages публікує теку `docs/` з гілки `main`: опис з посиланнями (`docs/index.html`, пишеться вручну), демо `docs/demo/`, перегляд як на телефоні `docs/phone.html`, QR-код. Ядро, інтерфейс і демо-варіант туди копіює скрипт; після змін у `engine/`, `ui/` або демо:

```
uv run scripts/build_docs.py
```

## Правила

- У сценарії, що йде на сайт, немає полів-підказок (`fault`, `rogue`, `expected`, `key`…): валідатор їх не пропускає.
- Ключі (`lesson/keys/`) не комітяться і не публікуються.
- Пушить автор курсу.
