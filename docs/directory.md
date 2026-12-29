# Группы, OU, состояние компьютера и SPN

Ориентир — схемы и Get/Test/Set ActiveDirectoryDsc `aefea1eb339e7a33d93488a7609f3a33a31974fd`.
Выполнение — Windows PowerShell 5.1 и модуль ActiveDirectory, без DSC. Нужны права на чтение всей управляемой области и соответствующие изменения. Закрепите доверенный `domain_controller` (строка, желательно конкретный записываемый DC) и при необходимости укажите `credential` — путь в Pillar к словарю `username`/`password`, не сам пароль. Иначе используются штатные подключение и учётная запись процесса. Для SPN оба поля — расширение относительно DSC.

## Общий контракт

Для каждого `ad_<slug>`: execution `get(settings)` → словарь или `null`, `ensure(settings, ensure='present', test=False)` → `result` и `changes`. В `get` и `absent` передавайте ключи, подключение и при необходимости `membership_attribute` группы. Дополнительные параметры только для удаления OU и SPN описаны ниже. Если объекта нет, `get` возвращает `null`, а не структуру DSC с `Ensure=Absent`. State `present(name, settings)` и, кроме состояния компьютера, `absent(name, settings)`; внешний `name` — только Salt ID. В Salt-API передавайте тот же словарь как `kwarg.settings`. Неизвестные поля, `null`, неверные типы и пустые идентификаторы запрещены. Пропущенные свойства существующего объекта не меняются.

```bash
salt-call --local ad_group.get settings='{"group_name":"ops"}'
salt-call --local ad_group.ensure settings='{"group_name":"ops","members_to_include":["alice"]}' test=True
```

Если в `ops` только `bob`, план для `members` — `old: [bob]`, `new: [alice, bob]`. Для создания/удаления меняется `ensure` между `absent` и `present`. При расхождении preview даёт `result: null` без записи; применение с независимым чтением — `true`, повтор без записи — `true` и `{}`. Ошибка вызова или провайдера прерывает execution и даёт отказ State. Нет транзакции: при частичном сбое сначала перечитайте каталог. Репликация, ACL, скрывающие объекты, и параллельные изменения могут влиять на результат.

## ADGroup → ad_group

Ключ `group_name` — sAMAccountName, не CN. `Get-ADGroup` читает также `distinguished_name` (только чтение). `common_name` (CN) при создании равен ключу, `path` — DN родителя, по умолчанию контейнер AD. Изменения через `Rename-ADObject` и `Move-ADObject` по GUID. `group_scope`: Global (по умолчанию при создании), DomainLocal или Universal; между первыми двумя переход через Universal. `category`: Security (по умолчанию) или Distribution. `description`, `display_name`, `managed_by` (DN), `notes` (info), `admin_description` (adminDescription) — строки, `''` очищает. Описательные строки сравниваются с учётом регистра, DN и CN — без. Создание, обновление и удаление — `New/Set/Remove-ADGroup`.

```yaml
ops-directory-members:
  ad_group.present:
    - settings:
        group_name: ops
        members_to_include: [alice]
```

`members` задаёт точный состав прямых участников, **`[]` удаляет всех**. Вместо него можно независимо задать `members_to_include` и `members_to_exclude`; пустой список в частичном режиме ничего не меняет. Строки без повторов и пересечений, порядок и регистр не важны. `membership_attribute`: SamAccountName (по умолчанию), DistinguishedName, ObjectGUID или SID. Используйте каноническое написание из AD. Для DN читаются прямые ссылки Members, иначе используется `Get-ADGroupMember` со сверкой количества и полученных DN (в том числе локальной ссылки на foreignSecurityPrincipal). Неоднозначный или неполный результат — ошибка. В отличие от DSC дубликаты входных значений отклоняются, а не сворачиваются молча. При изменении применяются только отличия через `Set-ADGroup -Add/-Remove` атрибута member в виде `<SID=…>`, сначала добавление. При одновременной смене области сначала меняется область; если старый состав препятствует переходу, сначала исключите несовместимых участников отдельным шагом.

### Междоменные участники

```yaml
ops-trust-links:
  ad_group.present:
    - settings:
        group_name: ops-remote
        group_scope: DomainLocal
        membership_attribute: SamAccountName
        members_to_include: ['CONTOSO\alice', 'FABRIKAM\alice']
```

* SAM без префикса ищется в выбранном домене. `DOMAIN\sam` переводится в SID через Windows NTAccount в контексте процесса, **не** через `credential`. Квалифицированные имена сопоставляются с текущими ссылками по SID. Для внешнего участника чтение возвращает квалифицированное имя; если Windows не сопоставила SID с именем — сам SID. При недоступном сопоставлении используйте `membership_attribute: SID` и канонические SID для всего списка.
* При конкретной ошибке одностороннего доверия `ActiveDirectoryServer:0,…GetADGroupMember` читаются объекты прямых ссылок через `Get-ADObject`, включая objectSid; другие ошибки не подавляются. Для `ObjectGUID` используйте формат с дефисами, поиск добавляемого объекта — в выбранном домене.
* Для `DistinguishedName` используйте фактические DN с компонентами DC. Для другого домена проверяется список `Get-ADForest.Domains` перед обращением к нему по DNS-имени с теми же учётными данными. Для локального `CN=S-…,CN=ForeignSecurityPrincipals,…` SID извлекается из CN. Произвольные DN другого леса не используются как адрес подключения. Нужны доверие, разрешение имён и совместимая область группы; это не создание доверия.

## ADOrganizationalUnit → ad_organizational_unit

Ключи `name` и `path` — имя и существующий DN родителя. `Get-ADOrganizationalUnit` ищет на один уровень, `distinguished_name` только для чтения. `description` — строка с учётом регистра, `''` очищает. `protected_from_accidental_deletion` — bool, при создании `true`. `New/Set/Remove-ADOrganizationalUnit` не перемещают OU. В отличие от DSC `absent` по умолчанию не снимает защиту. Для совмещённого снятия защиты и удаления явно передайте `protected_from_accidental_deletion: false` в `absent`. Если второй шаг не удался, OU может остаться без защиты. При отсутствии родителя (`ADIdentityNotFoundException`) чтение даёт `null`, удаление не требуется, `present` завершается ошибкой. При обновлении пропущенные описание и защита не сбрасываются. Рекурсивное удаление не запрашивается.

```yaml
engineering-container:
  ad_organizational_unit.present:
    - settings:
        name: Engineering
        path: DC=example,DC=test
        protected_from_accidental_deletion: true
```

У группы и OU `restore_from_recycle_bin: true` разрешает перед созданием искать удалённый объект через `Get-ADObject` и восстанавливать через `Restore-ADObject`. Нужны включённая корзина и права. Поиск группы по SAM, OU по последнему имени и родителю; несколько кандидатов — отказ вместо выбора самого свежего по последнему RDN, как в DSC, ни одного — создание. Preview восстановления показывает только появление объекта: прежние свойства и связи доступны после восстановления. После проверки GUID согласуются явно заданные свойства. Восстановление группы может вернуть прежние права.

## ADObjectEnabledState → ad_object_enabled_state

Ключи `identity` (DN, GUID, SID или SAM компьютера) и `object_class` (только Computer). Обязательный для `present` bool `enabled` сравнивается с Enabled из `Get-ADComputer`; `Set-ADComputer` изменяет только флаг. Нет создания или удаления: отсутствие при `present` — ошибка, отключение задаётся `false`. При `get` отсутствие даёт `null`; возвращается переданный `domain_controller`, но не реквизиты подключения.

```yaml
activate-prestaged-computer:
  ad_object_enabled_state.present:
    - settings:
        identity: CLU_CNO01
        object_class: Computer
        enabled: true
```

## ADServicePrincipalName → ad_service_principal_name

Ключ `service_principal_name` — полный SPN. Для `present` нужен `account` — SAM, включая `$` у компьютера. `Get-ADObject` ищет владельца и цель в выбранном домене, не во всём лесу. `Set-ADObject` добавляет или удаляет только заданное значение servicePrincipalName. При нескольких владельцах `get` возвращает `account` как отсортированные SAM через `;` (только диагностика). В отличие от DSC перенос и очистка дубликатов требуют `allow_reassign: true`. `present` сначала проверяет единственную цель по SAM, затем снимает SPN только с посторонних GUID и при необходимости добавляет цели. При отказе добавления SPN может остаться свободным. `absent` по одному ключу отвязывает SPN от единственного владельца; с `allow_reassign: true` — от всех. Необязательный `account` при удалении ограничивает действие одним ожидаемым владельцем: несовпадение или несколько владельцев — отказ. Для отсутствующего SPN не передавайте пустую строку вместо пропуска `account`. После записи движок повторно проверяет владение; остаточный дубль или неверный владелец означают ошибку, а не повторную запись.

```yaml
web-http-registration:
  ad_service_principal_name.present:
    - settings:
        service_principal_name: HTTP/web.example.test
        account: WEB$
```

Проверки `tests/test_directory.py` и `tests/test_parity_directory.py` — офлайн, с подменой командлетов. Реальные права, доверия, перевод имён и SID, ADWS, корзина, ограничения изменения области групп, уникальность SPN в лесу и применение через установленный Salt требуют отдельного стенда.
