# Развёртывание AD DS

Ориентир — ActiveDirectoryDsc `aefea1eb339e7a33d93488a7609f3a33a31974fd`.
Вместо DSC используются Windows PowerShell 5.1, ActiveDirectory и ADDSDeployment.
Установку компонентов Windows Server, настройку DNS клиента и перезагрузки выполняет оператор или формула.
Примеры независимы: не разворачивайте новый лес и дополнительный контроллер на одном узле.

## Общий контракт

Для каждого `ad_<ресурс>`: `get(settings)` → словарь наблюдения. При отсутствии возвращается
`domain_exist: false`, `ensure: false` (DC и учётная запись) либо `is_available: false`.
Это логические выходные поля, в том числе `ensure` (в MOF строка, в Get DSC логическое значение).
Не задавайте их в `settings`; аргумент операции `ensure` допускает только `present`.

`ensure(settings, ensure='present', test=False)` → `result` и `changes` с `old`/`new`;
State `present(name, settings)` использует тот же план. Salt ID — метка, не имя компьютера.
`absent` нет: понижение роли, удаление и автоматические перезагрузки не выполняются.
План изменения даёт `result: null`, повтор без расхождений — `true` и `{}`.
Ошибка чтения, записи или независимой проверки — отказ, а не отсутствие или подтверждение отката.
При нескольких изменениях возможен частичный результат; проверьте каталог и репликацию перед повтором.

`domain_name` — DNS-имя ASCII без завершающей точки (исключение для дочернего домена ниже).
Используйте только доверенные домены. `credential` и `dns_delegation_credential` — пути в Pillar
к словарям `username`, `password`; `safe_mode_administrator_password` — путь к строке пароля DSRM.
Значения не возвращаются; DSRM задаётся только при установке, не сверяется и не ротируется.
В `get` передавайте ключи, при необходимости реквизиты и только указанные дополнительные поля чтения.
Пустые строки, `null` и неизвестные поля запрещены. Неуказанные свойства не исправляются;
при создании применяются нативные значения по умолчанию. Флаги — YAML `true`/`false`.

**Локальная установка** `ad_domain` и `ad_domain_controller`: для `present` обязателен путь к паролю DSRM.
Если узел ещё не DC, также необходимо `allow_deployment: true`, иначе отказ даже при планировании.
План создания: `ensure: {old: absent, new: present}`. После отправки Install-ADDS* с
`NoRebootOnCompletion` Execution и State возвращают `result: false`, `changes: {}`,
`reboot_required: true` и `reboot_requested` на верхнем уровне. Только при явном
`suppress_reboot: false` запрос оркестратору равен `true`; пропуск и `true` подавляют запрос,
но не необходимость перезагрузки. В DSC для домена пропуск равнозначен `false`; Salt требует
явного разрешения, распространяет флаг и на DC и не вызывает перезагрузку сам.
`get`, preview, обновление уже установленного DC и повтор без изменений не запрашивают рестарт.
После перезагрузки повторите проверку. При обнаружении признака незавершённого повышения повтор блокируется.
`database_path`, `log_path`, `sysvol_path` — строки путей, задаются только при установке, читаются из реестра.

## ad_domain — ADDomain

Цель — домен локального DC, а не проверка наличия удалённого леса. На DC проверяются домен,
локальный SYSVOL и чтение домена/леса через localhost. Чужой домен — ошибка. В ответе также
`domain_exist`, `dns_root`, `forest`, `parent_domain_name`, `domain_net_bios_name`, `domain_mode`, `forest_mode`.
После создания ресурс не меняет уровни, имена и пути.

```yaml
bootstrap-forest:
  ad_domain.present:
    - settings:
        domain_name: example.test
        safe_mode_administrator_password: ad:dsrm
        allow_deployment: true
        forest_mode: WinThreshold
        domain_mode: WinThreshold
```

Без `parent_domain_name` создаётся лес (`Install-ADDSForest`) от текущего пользователя, `credential` не нужен.
С ним — `Install-ADDSDomain`, требуется `credential`; `domain_type: ChildDomain` по умолчанию
(`domain_name: branch` → `branch.example.test`), либо `TreeDomain` с полным DNS-именем.
`parent_domain_name` и `domain_type` допустимы и в `get`. Только при установке: `domain_net_bios_name`
до 15 символов, `dns_delegation_credential` включает делегирование DNS, `domain_mode` и для нового леса
`forest_mode`: `Win2008`, `Win2008R2`, `Win2012`, `Win2012R2`, `WinThreshold`, `Win2025` по поддержке ОС.
`domain_type` в чтении отражает параметр запроса (по умолчанию `ChildDomain`), не способ создания.
При `LocatorDCPromoPreRebootHint` чтение показывает `promotion_pending: true`, `domain_exist: true`
(защита от повторной установки, а не проверка доступности); `present` блокируется.
В отличие от Get-DomainObject DSC при ошибках чтения домена нет скрытых 15 повторов по 30 секунд:
для ожидания готовности используйте `ad_wait_for_domain`.

## ad_wait_for_domain — WaitForADDomain

```yaml
wait-east:
  ad_wait_for_domain.present:
    - settings:
        domain_name: example.test
        site_name: East
        credential: ad:admin
        wait_timeout: 300
```

`get` и preview проверяют один раз, без сна. Поиск DC с ADWS и проверка DNS-корня через `Get-ADDomain`
строже DSC FindOne (`discovery_method: ADWS` по умолчанию). Для штатного критерия DSC укажите
`discovery_method: FindOne`: .NET DirectoryContext и DomainController.FindOne с необязательным сайтом,
без требования ADWS. Возвращается сайт найденного DC либо `null`, а не запрошенный сайт. Без `credential` используется текущая учётная запись. Опциональные `site_name` и
`wait_for_valid_credentials` допустимы и при чтении. При недоступности возвращается `is_available: false`,
план — `is_available: {old: false, new: true}`. Только apply повторяет чтение с интервалом до 5 с;
`wait_timeout` — целые 0–3300 с, по умолчанию 300, 0 без ожидания. Время вызова AD может превысить интервал.
По тайм-ауту отказ. Ошибки аутентификации не повторяются, кроме явного `wait_for_valid_credentials: true`;
учитывайте риск блокировки. Кэш DNS всего узла не очищается. `get` также принимает и отражает
`wait_timeout`, `restart_count`, `wait_for_valid_credentials` как параметры проверки, а не состояние AD.

`restart_count` — 0 (по умолчанию, без рестартов) или явный лимит 1–10 запросов после тайм-аута.
Пример: в `wait-east` добавьте `restart_count: 2` в `settings`. Одна неудачная попытка apply тратит
один запрос, даже если формула не перезагрузила узел. Ответ как для установки, оба признака
перезагрузки `true`. При исчерпании лимита — отказ без нового запроса. Для всех запусков с той же
парой домен/сайт счётчик общий: DWORD в `HKLM\SOFTWARE\SaltextAD\WaitForDomain`, имя — SHA256
верхнего регистра `domain:site` в UTF-8. Изменения сериализованы локальным мьютексом; требуются права
на этот раздел. При успешной проверке с положительным лимитом оставшийся счётчик сбрасывается только
на apply (`restart_attempts: {old: 1, new: 0}`), повтор пустой. При нуле старый счётчик не меняется.
Не запускайте конкурирующие сценарии ожидания для одной цели.

```bash
salt-call --local ad_wait_for_domain.get settings='{"domain_name":"example.test","site_name":"East","credential":"ad:admin"}'
salt-call --local ad_wait_for_domain.ensure settings='{"domain_name":"example.test","site_name":"East","credential":"ad:admin","wait_timeout":300}' test=True
```

## ad_domain_controller — ADDomainController

```yaml
promote-replica:
  ad_domain_controller.present:
    - settings:
        domain_name: example.test
        credential: ad:admin
        safe_mode_administrator_password: ad:dsrm
        site_name: East
        install_dns: true
        is_global_catalog: true
        allow_deployment: true
```

Ключ `domain_name`, компьютер всегда локальный. `credential` обязателен для `present`.
Установка через `Install-ADDSDomainController`; `installation_media_path` (путь IFM) и `install_dns`
только на этом шаге. Путь IFM после установки не наблюдаем (`null`); `use_existing_account`
можно передать в `get`, это отражение параметра запроса, а не история установки. Чтение `install_dns` отражает наличие службы DNS, не её запуск.
`read_only_replica: true` требует `site_name`; тип существующей реплики менять нельзя.
Для заранее подготовленного отключённого RODC задайте `use_existing_account: true` **вместо**
`site_name`, `read_only_replica`, `install_dns`, `is_global_catalog` и параметров политики.
После повышения проверяются указанные сайт и GC. Например, смена сайта даёт `site_name: {old: West, new: East}`.

`flexible_single_master_operation_role` — список требуемых ролей из `DomainNamingMaster`, `SchemaMaster`,
`InfrastructureMaster`, `PDCEmulator`, `RIDMaster`. Перенос только с `allow_role_transfer: true`, на доступный
для записи DC, через текущего владельца без захвата. Остальные роли не снимаются; `[]` ничего не переносит.
Применяется на уже повышенном узле. Учитывайте задержку репликации при проверке через PDC.

## ad_read_only_domain_controller_account — ADReadOnlyDomainControllerAccount

```yaml
stage-branch:
  ad_read_only_domain_controller_account.present:
    - settings:
        domain_controller_account_name: BRANCH01
        domain_name: example.test
        site_name: East
        credential: ad:admin
        is_global_catalog: true
        install_dns: true
```

Ключи: `domain_controller_account_name` (короткое имя компьютера до 15 символов), `domain_name`.
Для `present` обязательны `site_name` и `credential`. Поиск и обновление через PDC домена;
`Add-ADDSReadOnlyDomainControllerAccount` создаёт объект, не повышает компьютер. `enabled` только читается,
отключённая запись уже существует. Обычный записываемый DC с тем же именем вызывает отказ.
`install_dns` только при создании, не выдаётся как наблюдаемое состояние подготовленной записи.

### Общие настройки существующего DC и записи RODC

`site_name` меняет сайт, `is_global_catalog` — младший бит NTDS options с сохранением прочих флагов.
Для RODC (в `ad_domain_controller` обязательно `read_only_replica: true`) доступны:

- `delegated_administrator_account_name` — локальный для домена sAMAccountName, также допустим `NETBIOS\имя`
  с проверкой префикса домена. Задаёт ManagedBy, чтение и сравнение по короткому имени;
  сброс делегата не поддержан.
- `allow_password_replication_account_name` и `deny_password_replication_account_name` — списки sAMAccountName без префикса,
  без дублей и пересечений, регистр и порядок не важны. Требуется `allow_policy_replacement: true`.
  Указанный список приводится к точному составу добавлением и удалением разницы, `[]` очищает его.
  Пропуск сохраняет список. Очистка запретов может ослабить защиту. Пустые списки передаются и при установке;
  если версия ADDSDeployment их не принимает, операция завершится ошибкой, а не подменит их defaults. Не назначайте одну политику двум ресурсам одновременно.

Проверено офлайн: Python-валидация и сценарии Windows PowerShell с подменёнными командами
(`tests/test_deployment.py`). Реальное повышение, права, FSMO, политика, репликация, перезагрузка и запуск
через установленный Salt на Windows Server не проверялись.
