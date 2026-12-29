# ADUser → ad_user

## Дополнительные текстовые LDAP-атрибуты

```yaml
employee-profile:
  ad_user.present:
    - settings:
        domain_name: example.test
        user_name: ada
        attributes:
          employeeType: Staff
          roomNumber: ['305', '306']
        attributes_to_include:
          otherTelephone: ['101']
        attributes_to_exclude:
          otherTelephone: ['100']
        attributes_to_clear: [departmentNumber]
```

`attributes` задаёт точное значение: строка для одиночного поля, список строк или одна строка для многозначного. Порядок значений не важен, регистр при полной замене учитывается. Для `attributes_to_include` и `attributes_to_exclude` нужны непустые списки и многозначные поля: эти операции используют Add/Remove и сохраняют остальные элементы. Они допускаются вместе только для непересекающихся значений (без учёта регистра). Для очистки используйте только `attributes_to_clear`, не `null`, пустую строку или `[]`. Пропущенные поля не изменяются. Ключи изменений — `attributes.<имя>`. Не передавайте секреты: значения видны в Salt и плане. Это `present`: при отсутствии пользователя он создаётся. Восстановление из корзины и ротацию пароля выполняйте отдельными состояниями.

По умолчанию разрешены `employeeType`, `departmentNumber`, `roomNumber`, `businessCategory`, `personalTitle`, `otherTelephone`, `otherMobile`, `otherMailbox`, `otherHomePhone`, `otherPager`, `otherFacsimileTelephoneNumber`, `extensionAttribute1`…`extensionAttribute15`. Фактическая доступность определяется схемой вашего леса. Для собственных полей укажите точные имена **в конфигурации minion**, не в Pillar или settings:

```text
ad_user_ldap_attributes:
  - acmeBranch
  - carLicense
```

Разрешайте только несекретные поля профиля. Поддерживаются существующие `Directory String` (2.5.5.12) класса user. Расширение не создаёт схему. Проверяются размер, кратность, системные и конфиденциальные признаки, для изменения существующего объекта — `allowedAttributesEffective`. На создание окончательные права проверяет AD. Не поддерживается универсальная запись `altSecurityIdentities`, пароля, SPN, системных флагов и других зарезервированных полей. Стандартные свойства с собственным параметром ad_user задавайте этим параметром.

```bash
salt-call --local ad_user.get settings='{"user_name":"ada","domain_name":"example.test","attribute_names":["employeeType","otherTelephone"]}'
```

Запрошенные значения находятся в `attributes`. Пустые одиночные поля возвращаются как `null`, многозначные — как `[]`. Убедитесь в наличии прав чтения. Без `attribute_names` дополнительные атрибуты не запрашиваются.

## Действующая парольная политика

```bash
salt-call --local ad_user.resultant_password_policy settings='{"user_name":"ada","domain_name":"example.test","domain_controller":"dc01.example.test"}'
```

Только чтение. Вход: SAM и домен, необязательные `domain_controller` и `credential` (путь Pillar). Требуются права чтения пользователя, результирующей PSO и политики домена. При отсутствии пользователя — `null`. Для согласованного снимка укажите один DC. Выбор выполняет AD, не Salt: `Get-ADUserResultantPasswordPolicy` сверяется с `msDS-ResultantPSO`. Расхождение — ошибка. Если оба источника не показывают PSO, читается политика домена. Не используйте ограниченную видимость PSO как доказательство отсутствия политики.

Ответ: `source` (`fine_grained` или `domain_default`), `policy_name`, `precedence` (оба `null` для домена), `object_guid`, `user_name`, `domain_name` и девять параметров политики. Интервалы — строки TimeSpan `c`, не минуты. Это диагностический ответ, не вход для State.


Эта карточка заменяет раздел ADUser в `accounts.md`. Основа — ActiveDirectoryDsc
`aefea1eb339e7a33d93488a7609f3a33a31974fd`; [сопоставление свойств](parity/user.tsv).
Нужны Windows PowerShell 5.1, ActiveDirectory, видимость объекта и его атрибутов,
права на соответствующие операции. Проверено с подменой командлетов, не в домене.

## Ключ и жизненный цикл

`user_name` — точный SAM пользователя без `$` на конце; не SID, DN или GUID.
`domain_name` — DNS-домен, используется и без управления паролем. Вместо обычного
выбора DC по домену лучше указать доверенный записываемый `domain_controller`:
проверяется DNSRoot, все операции идут на этот сервер. `credential` — необязательный
путь Pillar к словарю `username`, `password`, иначе используется текущий контекст.
`name` состояния — метка Salt, не имя в каталоге.

```yaml
profile-ada:
  ad_user.present:
    - settings:
        domain_name: example.test
        domain_controller: dc1.example.test
        user_name: ada
        common_name: Ada Lovelace
        display_name: Ada Lovelace
        password: 'ad:initial:ada'
        change_password_at_logon: true
        enabled: true
```

```bash
salt-call --local ad_user.get settings='{"user_name":"ada","domain_name":"example.test","domain_controller":"dc1.example.test"}'
salt-call --local ad_user.ensure settings='{"user_name":"ada","domain_name":"example.test","domain_controller":"dc1.example.test","display_name":"Ada Lovelace"}' test=True
```

`get(settings)` возвращает снимок Get-ADUser либо `null`. `test(settings, ensure='present')`
возвращает логический признак соответствия. `ensure(settings, ensure='present', test=False)`
возвращает `result`, `changes`. Для Ada с прежним `display_name: Ada` пример preview
покажет `display_name: {old: Ada, new: Ada Lovelace}`, `result: null`, без записи.
После применения и контрольного чтения повтор даёт `true`, `{}`. `ad_user.absent`
либо `ensure='absent'` удаляет по GUID (Remove-ADUser), не отключает. При создании
и удалении в изменениях есть `ensure`. Ошибка вызова или провайдера — исключение,
в State — `result: false`. Операции не атомарны, откат не гарантирован.

* `common_name` — CN, при создании New-ADUser получает его сразу в `-Name`
  (по умолчанию SAM), без промежуточного переименования DSC. На существующей
  записи изменение `path` (DN контейнера) и CN выполняют Move-ADObject и
  Rename-ADObject по GUID после Set-ADUser. `distinguished_name` — только чтение.
* `restore_from_recycle_bin: true` разрешает вернуть прежнюю учётную запись **с её
  правами и паролем**. Требуются корзина AD и доступ к удалённым объектам.
  При отсутствии активной записи выбирается последний по `whenChanged` неутилизированный
  удалённый пользователь именно с этим SAM, а не только прежним CN, как в DSC.
  Равные последние метки — ошибка. Нет кандидата — обычное создание; ошибка восстановления
  не приводит к созданию. В плане — GUID восстановления и `ensure`; свойства после
  восстановления заранее неизвестны. Restore-ADObject учитывает путь и CN, затем
  сверяется GUID и применяются заданные поля как к существующей записи.
* Пропуск сохраняет значение. `null`, неизвестные ключи и числа вместо флагов запрещены.
  `''` очищает текстовый атрибут, но не ключи, путь или CN. `manager` — DN,
  `logon_workstations` — строка через запятые. Текст и CN сравниваются с учётом регистра
  (строже DSC), путь — без. `service_principal_names` и `proxy_addresses` полностью
  заменяют набор, `[]` очищает; порядок не важен, дубли без учёта регистра запрещены.
  Для адресов регистр значим (`SMTP:` и `smtp:`), для SPN нет.
* `thumbnail_photo` — Base64 или абсолютный путь к локальному `.jpg`/`.jpeg` на
  фиксированном диске миниона, до 100 КиБ. Только доверенные файлы: без UNC,
  потоков NTFS и ссылок, для файла проверяется сигнатура JPEG. `''` удаляет фото.
  В `get` доступны Base64 (`thumbnail_photo`) и совместимый с DSC MD5
  (`thumbnail_photo_md5`), без картинки оба `null`. MD5 требует разрешения политики
  платформы. `thumbnail_photo_hash` остаётся SHA-256, без картинки `''`;
  в diff только SHA-256. Защищайте вывод `get`: он содержит персональные данные.

## Пароли

`password` — ссылка на строку Pillar, не значение и не логин. По умолчанию
`password_never_resets: true`: только создание, не замена при изменении Pillar.
Без явного `enabled` новая запись включается только с паролем, существующая
не включается автоматически (у DSC `Enabled` по умолчанию true). Чтобы управлять
включением как в DSC, задайте `enabled: true`; при создании нужен пароль либо
явное `password_not_required: true`. В отличие от DSC допустима подготовка
отключённой записи с начальным паролем. Предупреждение New-ADUser считается
ошибкой: объект мог быть создан без пароля. `change_password_at_logon` задаётся
только при создании, читается по `pwdLastSet=0`, несовместим с одновременным
`password_never_expires: true`. Для существующих оба значения этого параметра
игнорируются, как при записи DSC.

Для разового административного сброса выполните **отдельный** `ad_user.ensure`
с ключами, фиксированным `domain_controller`, при необходимости `credential`,
ссылкой `password` на новый секрет и следующими полями:

* `password_never_resets: false`;
* `expected_object_guid` — строка `object_guid` из `get`;
* `expected_pwd_last_set` — точная положительная десятичная строка `pwd_last_set`
  из того же снимка (Windows FILETIME, не число JSON); при нуле режим недоступен;
* необязательно `password_authentication`: `Default` (по умолчанию) или `Negotiate`
  для `-AuthType` командлета, **не** для пробного входа пользователя.

Сохраните исходные значения для одного задания, не вычисляйте их заново на каждом
highstate. Сначала используйте `test=True`: при совпадении версии планируется
`password_reset: {old: false, new: true}`. Применение повторно читает объект и
однократно вызывает Set-ADAccountPassword -Reset. Смена GUID, отсутствие объекта,
недоступная или меньшая метка — отказ. Большая метка означает, что задание устарело:
записи не будет. Контрольное чтение проверяет продвижение метки, **не** равенство
пароля. В отличие от DSC нет проверки реквизитов входом ни в одном режиме.
Это не атомарная условная запись: исключите параллельных операторов и смену DC.
При неопределённом результате не повторяйте запрос автоматически.
