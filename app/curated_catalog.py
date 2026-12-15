"""Small offline reference catalogue, reviewed against public vendor advisories."""

from .models import Vulnerability, Remediation

RECORDS = [
    (
        'CVE-2023-38039',
        'haxx',
        'curl',
        '7.84.0',
        '8.3.0',
        7.5,
        'Неограниченное накопление HTTP-заголовков в libcurl может исчерпать память.',
        'Обновить curl/libcurl до 8.3.0 или установить исправление поставщика; при невозможности обновления ограничить заголовки ответа.',
        'https://curl.se/docs/CVE-2023-38039.html',
    ),
    (
        'CVE-2023-46218',
        'haxx',
        'curl',
        '7.46.0',
        '8.5.0',
        6.5,
        'Ошибка проверки домена cookie по Public Suffix List может привести к отправке cookie постороннему домену.',
        'Обновить curl/libcurl до 8.5.0 или установить исправление поставщика; проверить использование cookies и PSL.',
        'https://curl.se/docs/CVE-2023-46218.html',
    ),
    (
        'CVE-2024-7264',
        'haxx',
        'curl',
        '7.32.0',
        '8.9.1',
        6.5,
        'Чтение за пределами буфера при разборе ASN.1 в libcurl при определённых TLS-библиотеках.',
        'Обновить curl/libcurl до 8.9.1 или установить исправление поставщика; проверить используемую TLS-библиотеку.',
        'https://curl.se/docs/CVE-2024-7264.html',
    ),
    (
        'CVE-2022-31813',
        'apache',
        'http_server',
        '2.4.0',
        '2.4.54',
        9.8,
        'mod_proxy может не передать X-Forwarded-* серверу приложения при определённом заголовке Connection.',
        'Обновить Apache HTTP Server до 2.4.54 или установить исправление поставщика; проверить обработку заголовков и доступ по IP.',
        'https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2022-31813',
    ),
    (
        'CVE-2022-23943',
        'apache',
        'http_server',
        '2.4.0',
        '2.4.53',
        9.8,
        'Запись за пределами буфера в модуле mod_sed при определённой конфигурации Apache HTTP Server.',
        'Обновить Apache HTTP Server до версии 2.4.53 или более поздней исправленной версии; проверить использование mod_sed.',
        'https://httpd.apache.org/security/vulnerabilities_24.html',
    ),
    (
        'CVE-2024-38474',
        'apache',
        'http_server',
        '2.4.0',
        '2.4.60',
        9.8,
        'Проблема кодирования подстановок mod_rewrite может привести к раскрытию или выполнению сценариев при определённых правилах.',
        'Обновить Apache HTTP Server до 2.4.60 или новее и проверить совместимость правил mod_rewrite.',
        'https://httpd.apache.org/security/vulnerabilities_24.html',
    ),
    (
        'CVE-2024-38475',
        'apache',
        'http_server',
        '2.4.0',
        '2.4.60',
        9.1,
        'Небезопасные подстановки mod_rewrite могут раскрыть файлы при определённой конфигурации.',
        'Обновить Apache HTTP Server до 2.4.60 или новее и проверить правила mod_rewrite.',
        'https://httpd.apache.org/security/vulnerabilities_24.html',
    ),
    (
        'CVE-2022-22576',
        'haxx',
        'curl',
        '7.33.0',
        '7.83.0',
        8.1,
        'Повторное использование OAuth2-соединения libcurl с другими учётными данными при работе с SASL-протоколами.',
        'Обновить curl/libcurl до 7.83.0 или установить исправление поставщика; проверить приложения, использующие OAuth2 через SASL.',
        'https://curl.se/docs/CVE-2022-22576.html',
    ),
    (
        'CVE-2023-23914',
        'haxx',
        'curl',
        '7.77.0',
        '7.88.0',
        9.1,
        'Командная утилита curl может не применять HSTS к последующим URL в одном запуске.',
        'Обновить curl до 7.88.0 или установить исправление поставщика; временно явно использовать HTTPS в адресах.',
        'https://curl.se/docs/CVE-2023-23914.html',
    ),
    (
        'CVE-2022-22720',
        'apache',
        'http_server',
        '2.4.0',
        '2.4.53',
        9.8,
        'HTTP Request Smuggling при ошибке обработки тела входящего запроса в Apache HTTP Server 2.4.52 и ранее.',
        'Обновить Apache HTTP Server до 2.4.53 или более поздней поддерживаемой исправленной версии.',
        'https://httpd.apache.org/security/vulnerabilities_24.html',
    ),
    (
        'CVE-2022-42915',
        'haxx',
        'curl',
        '7.77.0',
        '7.86.0',
        8.1,
        'Ошибка double free при работе curl через HTTP-прокси с отдельными протоколами.',
        'Обновить curl/libcurl до версии 7.86.0 или установить исправление поставщика; до обновления исключить соответствующий HTTP-прокси.',
        'https://curl.se/docs/CVE-2022-42915.html',
    ),
    (
        'CVE-2022-3602',
        'openssl',
        'openssl',
        '3.0.0',
        '3.0.7',
        7.5,
        'Переполнение буфера при проверке ограничений имени сертификата X.509.',
        'Обновить OpenSSL 3.0 до 3.0.7 или установить исправление поставщика.',
        'https://mta.openssl.org/pipermail/openssl-project/2022-November/003047.html',
    ),
    (
        'CVE-2023-38545',
        'haxx',
        'curl',
        '7.69.0',
        '8.4.0',
        8.8,
        'Переполнение буфера при использовании SOCKS5-прокси с удалённым разрешением имени.',
        'Обновить curl/libcurl до 8.4.0 или применить исправление поставщика; до обновления не использовать socks5h.',
        'https://curl.se/docs/CVE-2023-38545.html',
    ),
    (
        'CVE-2022-3786',
        'openssl',
        'openssl',
        '3.0.0',
        '3.0.7',
        7.5,
        'Переполнение буфера при проверке сертификата X.509.',
        'Установить OpenSSL 3.0.7 или исправление производителя дистрибутива.',
        'https://mta.openssl.org/pipermail/openssl-project/2022-November/003047.html',
    ),
    (
        'CVE-2021-41773',
        'apache',
        'http_server',
        '2.4.49',
        '2.4.50',
        7.5,
        'Обход путей в Apache HTTP Server 2.4.49 при определённой конфигурации.',
        'Обновить Apache HTTP Server до поддерживаемой исправленной версии; проверить ограничения доступа к каталогам.',
        'https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2021-41773',
    ),
    (
        'CVE-2021-42013',
        'apache',
        'http_server',
        '2.4.49',
        '2.4.51',
        9.8,
        'Обход путей и возможное выполнение кода в Apache HTTP Server 2.4.49–2.4.50 при определённой конфигурации.',
        'Обновить Apache HTTP Server как минимум до 2.4.51 или до актуальной исправленной версии.',
        'https://httpd.apache.org/security/vulnerabilities_24.html#CVE-2021-41773',
    ),
    (
        'CVE-2022-22965',
        'vmware',
        'spring_framework',
        '5.3.0',
        '5.3.18',
        9.8,
        'Возможное выполнение кода Spring Framework при определённых условиях развёртывания.',
        'Обновить Spring Framework до исправленной поддерживаемой версии; проверить конфигурацию Java и развёртывания.',
        'https://nvd.nist.gov/vuln/detail/CVE-2022-22965',
    ),
    (
        'CVE-2021-44228',
        'apache',
        'log4j',
        '2.13.0',
        '2.15.0',
        10.0,
        'Возможное выполнение кода в log4j-core при определённых условиях.',
        'Обновить log4j-core до поддерживаемой исправленной версии с учётом версии Java и рекомендаций Apache.',
        'https://nvd.nist.gov/vuln/detail/CVE-2021-44228',
    ),
]


CONDITIONS = {
    'CVE-2023-38039': 'Проверить использование libcurl для обработки HTTP-ответов, фактическую версию библиотеки и исправления поставщика пакета.',
    'CVE-2023-46218': 'Проверить использование cookie, поддержку Public Suffix List и исправления поставщика пакета.',
    'CVE-2024-7264': 'Проверить TLS-библиотеку и версию: GSKit с 7.32.0, GnuTLS с 7.42.0, Schannel с 7.50.0, Secure Transport с 7.79.0, mbedTLS с 8.9.0; проверить исправления поставщика.',
    'CVE-2022-31813': 'Проверить использование mod_proxy, передачу X-Forwarded-* и наличие проверки доступа по IP на сервере приложения; сверить исправления поставщика.',
    'CVE-2023-38545': 'Проверить использование SOCKS5 с разрешением имени прокси, конфигурацию и исправления поставщика пакета; перенос исправления в старую версию не определяется.',
    'CVE-2021-41773': 'Проверить настройки Alias, ограничения доступа к файлам и, для возможного выполнения кода, использование CGI; проверить исправления поставщика.',
    'CVE-2021-42013': 'Проверить настройки Alias, ограничения доступа к файлам, CGI и исправления поставщика; исправление CVE-2021-41773 в 2.4.50 было неполным.',
}


IMPACTS = {
    'CVE-2023-38039': 'A',
    'CVE-2023-46218': 'CI',
    'CVE-2024-7264': 'CA',
}


def seed(db):
    for (
        cve,
        vendor,
        product,
        start,
        end,
        cvss,
        description,
        guidance,
        source,
    ) in RECORDS:
        if not db.get(Vulnerability, cve):
            db.add(
                Vulnerability(
                    cve_id=cve,
                    vendor=vendor,
                    product=product,
                    version_start=start,
                    version_end=end,
                    end_inclusive=False,
                    cvss=cvss,
                    epss=0,
                    kev=False,
                    impact=IMPACTS.get(cve, 'CIA'),
                    description=description,
                    snapshot='curated-2026-12',
                    conditions=CONDITIONS.get(
                        cve, 'Условия эксплуатации необходимо проверить'
                    ),
                )
            )
        existing = db.get(Vulnerability, cve)
        if (
            existing
            and existing.snapshot == 'curated-2026-12'
            and existing.conditions == 'Условия эксплуатации необходимо проверить'
            and cve in CONDITIONS
        ):
            existing.conditions = CONDITIONS[cve]
        old_remediation = db.get(Remediation, cve)
        if (
            cve == 'CVE-2021-41773'
            and old_remediation
            and old_remediation.source
            == 'https://httpd.apache.org/security/vulnerabilities_24'
        ):
            old_remediation.source = source
        if not db.get(Remediation, cve):
            db.add(Remediation(cve_id=cve, guidance=guidance, source=source))
    db.commit()
