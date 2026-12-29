# Лес, функциональные уровни и доверия

Ориентир — ActiveDirectoryDsc `aefea1eb339e7a33d93488a7609f3a33a31974fd`. Используются Windows PowerShell 5.1, ActiveDirectory и для доверий .NET DirectoryServices, без вызова DSC. Примеры независимы: это не порядок миграции. Не применяйте их без проверки топологии, прав, совместимости контроллеров и резервных копий.

Для каждого `ad_<slug>` доступны Execution `get(settings)` (словарь, для отсутствующего доверия — `null`), `ensure(settings, ensure='present', test=False)` и State `present(name, settings)`. Только доверие поддерживает `absent`. Salt ID — метка. В `get` передают ключи и при необходимости ссылки на учётные данные, а не желаемые свойства. В Pillar по указанному пути должна лежать пара `username`, `password`; её значения не входят в ответ. Остальные операции выполняются от имени процесса Salt. Неизвестные ключи, `null`, пустые строки и неверные типы запрещены. Пропущенные необязательные свойства не управляются. Флаги разрешения — bool, по умолчанию выключены; не входят в снимок.

Проверка: `get` → `ensure(..., test=True)` → после согласования `ensure(...)` → повтор. В State план даёт `result: null` при различиях, после подтверждения — `true`; повтор без записи — `true`, `changes: {}`. Изменения по полям имеют `old`/`new`. Ошибка чтения, записи или остаточное расхождение при отдельном контрольном чтении — отказ, а не автоматический повтор или откат. Репликация AD может задержать подтверждение.

## ADForestProperties · ad_forest_properties

Ключ `forest_name` — DNS-имя леса. Необязательный `credential` используется и при чтении, и при записи. `Get-ADForest`/`Set-ADForest` ↔ `user_principal_name_suffix` (UPNSuffixes), `service_principal_name_suffix` (SPNSuffixes): списки строк без дублей, порядок и регистр несущественны. Полный список заменяет набор, `[]` явно очищает его. Вместо замены можно указать для того же поля `_to_add` и/или `_to_remove`: только недостающие добавления и существующие удаления, без пересечения; `[]` ничего не делает. `get` возвращает полные наборы, а не команды изменения.

`tombstone_lifetime` — целые дни 2…2147483647, фактическое допустимое значение зависит от AD. Читается сохранённый атрибут `tombstoneLifetime` объекта Directory Service в разделе конфигурации указанного леса (`Get-ADRootDSE`, `Get-ADObject`), не вычисленное значение по умолчанию. Если атрибут не задан, при чтении возможен `null`. Значения ниже двух дней и `''` (в модульном тесте DSC приводится к нулю) блокируются, очистки этого атрибута нет. Перед обращением к Directory Service проверяется соответствие раздела `CN=Configuration,DC=…` имени леса. В отличие от DSC, чтение не полагается на раздел по умолчанию локального DC и тоже учитывает `credential`. `Set-ADObject` выполняется после суффиксов; изменения не атомарны. Сокращение срока может привести к потере возможности восстановления.

```yaml
add-login-alias:
  ad_forest_properties.present:
    - settings:
        forest_name: example.test
        user_principal_name_suffix_to_add: [alias.test]
        service_principal_name_suffix_to_remove: [legacy.test]
        tombstone_lifetime: 180
```

Например, при UPN `[old.test]` и остальных совпадающих полях план добавления даст `user_principal_name_suffix: {old: [old.test], new: [old.test, alias.test]}`. Проверка того же объекта: `salt-call --local ad_forest_properties.get settings='{"forest_name":"example.test"}'`.

## ADOptionalFeature · ad_optional_feature

Ключи `forest_fqdn` (корневой DNS-домен леса) и `feature_name` (Identity функции). `enterprise_administrator_credential` обязателен также для чтения. `Get-ADOptionalFeature` вызывается на DomainNamingMaster. `enabled` только для чтения: как в DSC, непустой EnabledScopes означает включённую функцию. Контракт рассчитан на функции уровня леса, не на отдельные доменные области. Перед включением проверяются RequiredForestMode и RequiredDomainMode. Явное пустое требование AD допустимо, отсутствие самого свойства блокирует запись. Уже включённая функция не требует `allow_enable` и не вызывает проверку доменного режима. Только с `allow_enable: true` возможен переход `enabled: false → true` через `Enable-ADOptionalFeature` в области ForestOrConfigurationSet. Операция может быть необратимой, выключение не поддерживается.

```yaml
activate-recycle-bin:
  ad_optional_feature.present:
    - settings:
        forest_fqdn: example.test
        feature_name: Recycle Bin Feature
        enterprise_administrator_credential: ad:enterprise
        allow_enable: true
```

## ADDomainFunctionalLevel · ad_domain_functional_level

Ключ `domain_identity` — Identity для `Get-ADDomain`. Для `present` обязателен `domain_mode` из `Windows2008R2Domain`, `Windows2012Domain`, `Windows2012R2Domain`, `Windows2016Domain`, `Windows2025Domain`. Сравнивается с DomainMode. При повышении нужен `allow_raise: true` для `Set-ADDomainMode`.

```yaml
raise-example-domain:
  ad_domain_functional_level.present:
    - settings:
        domain_identity: example.test
        domain_mode: Windows2016Domain
        allow_raise: true
```

## ADForestFunctionalLevel · ad_forest_functional_level

Ключ `forest_identity` — Identity для `Get-ADForest`. Для `present` обязателен `forest_mode` из `Windows2008R2Forest`, `Windows2012Forest`, `Windows2012R2Forest`, `Windows2016Forest`, `Windows2025Forest`. Сравнивается с ForestMode; повышение — `Set-ADForestMode` с `allow_raise: true`. Уровни доменов автоматически не меняются. Для обоих ресурсов понижение возможно только с `lower_from`, равным точному текущему уровню, и без `allow_raise: true`. Любой неожиданный исходный уровень блокирует запись. Возможность отката определяет сама AD: план изменения не подтверждает, что версия Windows, другие уровни и включённые функции его допускают. Модуль не отключает функции и не меняет связанные уровни. Ранг исходного уровня должен определяться по точному имени перечисления AD; совпадение уровня не требует разрешения. Поддержка 2025 зависит от версии модуля и AD; план не гарантирует готовность всех контроллеров.

```yaml
raise-example-forest:
  ad_forest_functional_level.present:
    - settings:
        forest_identity: example.test
        forest_mode: Windows2016Forest
        allow_raise: true
```

## ADDomainTrust · ad_domain_trust

Ключи `source_domain_name`, `target_domain_name` — разные DNS-имена без завершающей точки, порта или пути; для лесов нужны корневые домены. `get` читает видимые исходному домену связи через `Get-ADTrust`, определяет `trust_type` (`External` или `Forest`) и `trust_direction` (`Inbound`, `Outbound`, `Bidirectional` относительно источника). Нужны полные права чтения списка: скрытую ACL запись нельзя отличить от отсутствующей. Неоднозначные, внутрилесные и не-Uplevel связи не обслуживаются. Ошибки cmdlet не считаются отсутствием. Без `target_credential` это только локальный снимок. С этой ссылкой, включая план и контрольное чтение, проверяются оба домена: совпадение типа и зеркальные направления `Inbound` ↔ `Outbound`, `Bidirectional` ↔ `Bidirectional`. Форма `BiDirectional` из AD приводится к `Bidirectional`. Односторонняя запись, расхождение сторон, ошибка доступа или чужой источник — отказ, а не исправление или успешное удаление. Защищённый канал не диагностируется. Указывайте только доверенный адрес назначения: чтение удалённой стороны использует переданные реквизиты.

Для `present` нужны тип, направление и `target_credential`. Источник использует контекст процесса, цель — ссылку на Pillar. Создание и удаление отражаются в `changes.ensure`; направление меняется через UpdateTrustRelationship. Для смены типа требуется `allow_trust_recreation: true`: открываются обе пары контекстов, затем DeleteTrustRelationship и CreateTrustRelationship. Сбой второго шага может оставить стороны без доверия. Для явного `ad_domain_trust.absent` обязательны ключи, `target_credential` и совпадающий `trust_type`. Как в DSC, при удалении `trust_direction` и `allow_trust_recreation` не сравниваются и не влияют на действие; их можно опустить. По умолчанию `ensure=present`, пересоздание запрещено. `get` не возвращает параметры намерения, `Ensure` представлен наличием снимка или `null`. Для чтения тип определяется по ForestTransitive, а не по преобразованию имени .NET TrustType в тип контекста. Операции .NET меняют обе стороны; план не проверяет права на запись. Если после частичного сбоя стороны расходятся, нужна ручная сверка до следующей попытки.

```yaml
partner-inbound-trust:
  ad_domain_trust.present:
    - settings:
        source_domain_name: example.test
        target_domain_name: partner.test
        trust_type: External
        trust_direction: Inbound
        target_credential: ad:partner
```

Проверено офлайн: `tests/test_forest.py` — валидация, планы, вызовы записи и повторы с подменёнными командами и объектами .NET. Реальные леса, серверные ограничения, загрузка Salt и репликация этими тестами не проверяются.
