# Сторонние компоненты и лицензии

Код этого плагина распространяется под лицензией MIT (см. `LICENSE`).

Бинарник плагина статически слинкован и включает Rust-крейты из crates.io и vendored SDK. Точный список версий зафиксирован в `Cargo.lock`; условия конкретных лицензий определяются файлами лицензий каждого крейта.

Основные прямо используемые компоненты:

| Компонент | Назначение | Лицензия | Источник |
|---|---|---|---|
| `jarvis-plugin-sdk` (vendored) | Протокол обмена с ядром YaJarvis | MIT, Copyright (c) 2026 newfpv | `vendor/jarvis-plugin-sdk` (текст в `vendor/jarvis-plugin-sdk/LICENSE`), https://github.com/newfpv/YaJarvis |
| `boringtun` | WireGuard | BSD-3-Clause | https://github.com/cloudflare/boringtun |
| `smoltcp` | Пользовательский IP/TCP-стек | 0BSD | https://github.com/smoltcp-rs/smoltcp |
| `tokio` | Асинхронная среда выполнения и сокеты | MIT | https://github.com/tokio-rs/tokio |
| `rustls`, `tokio-rustls`, `rustls-pki-types` | TLS | Apache-2.0 OR ISC OR MIT / MIT OR Apache-2.0 | https://github.com/rustls |
| `rustls-webpki` | Проверка сертификатов | ISC | https://github.com/briansmith/webpki |
| `webpki-roots` | Корневые сертификаты Mozilla | CDLA-Permissive-2.0 | https://github.com/rustls/webpki-roots |
| `reqwest`, `hyper`, `http`, `http-body-util`, `bytes` | HTTP-клиент и обмен с координационным сервером | MIT / Apache-2.0 (см. `Cargo.toml` конкретного крейта) | https://github.com/seanmonstar/reqwest, https://github.com/hyperium |
| `x25519-dalek`, `chacha20poly1305`, `crypto_box`, `blake2`, `ring` | Криптография Noise/WireGuard и хеширование | BSD-3-Clause / MIT / Apache-2.0 / ISC (компонент `ring`: Apache-2.0 AND ISC) | https://github.com/dalek-cryptography, https://github.com/RustCrypto, https://github.com/briansmith/ring |
| `ruzstd` | Декодирование zstd карты сети | MIT | https://github.com/KillingSpark/zstd-rs |
| `serde`, `serde_json` | JSON-сериализация | MIT OR Apache-2.0 | https://github.com/serde-rs |
| `url`, `ipnet`, `if-addrs` | URL, IP-подсети, сетевые интерфейсы | MIT OR Apache-2.0 / MIT OR BSD-3-Clause | https://github.com/servo/rust-url, https://github.com/krisprice/ipnet, https://github.com/messense/if-addrs |

При распространении бинарного архива отдельно от репозитория текст этого файла доступен в репозитории по ссылке из манифеста (`homepage`). Полные тексты лицензий зависимостей содержатся в их исходных пакетах crates.io и в репозиториях по ссылкам выше.

Tailscale — зарегистрированный товарный знак Tailscale Inc. Этот проект является независимой реализацией протокола клиента для плагина YaJarvis и не связан официально с Tailscale Inc.
