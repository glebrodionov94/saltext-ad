# Парольные политики, явные разрешения и ключи KDS

Контракты по ActiveDirectoryDsc `aefea1eb339e7a33d93488a7609f3a33a31974fd`. Для каждого блока ниже `name` — только метка Salt. Те же `settings` (словарь, для Salt-API — JSON) принимает `ad_<ресурс>.ensure(settings, ensure="present", test=True)`. Для `.get(settings)` передайте только ключи и подключение. Чтение возвращает снимок либо отсутствие; ошибка доступа, неоднозначность и недоступность — ошибки, не отсутствие. План показывает `old/new` только для изменений, включая `ensure` при создании/удалении. Без `test` выполняется запись и отдельная проверка; повтор без дрейфа — `{}` без записи. Пропуск сохраняет значение при обновлении, при создании действуют defaults провайдера; null, неизвестные поля и пустые строки не принимаются (исключение — очистка двух строк PSO). Явные false и 0 учитываются. Нужен Windows PowerShell и ActiveDirectory. Для двух политик доступны `domain_controller` (Server) и `credential` (путь Pillar к username/password, не значение). Указывайте доверенный DC для согласованного чтения. Без них — текущий контекст.

## ADDomainDefaultPasswordPolicy

```yaml
baseline-passwords:
  ad_domain_default_password_policy.present:
    - settings:
        domain_name: example.test
        min_password_length: 14
        complexity_enabled: true
```

Ключ `domain_name` → Identity Get/Set-ADDefaultDomainPasswordPolicy. Только существующая политика, нет absent. Например, при длине 12 план 12 → 14, при уже включённой сложности меняется только длина. Поля обоих ресурсов: `complexity_enabled`, `reversible_encryption_enabled` (bool), `min_password_length`, `password_history_count`, `lockout_threshold` (целые 0…65535, фактические границы проверяет AD), `lockout_duration`, `lockout_observation_window`, `min_password_age`, `max_password_age` (здесь целые минуты UInt32 → TimeSpan; чтение и сравнение округляют до целых минут как ConvertFrom-TimeSpan DSC: ближайшее целое, половины к чётному; выход за UInt32 — ошибка).

## ADFineGrainedPasswordPolicy

Исключение из правила defaults: при создании без `reversible_encryption_enabled` провайдер явно задаёт `false` и показывает это в плане. На Windows Server 2022 без параметра наблюдалось `true`. До назначения субъектов проверяется сохранённое значение. При обновлении пропущенное поле не меняется. Если контрольное чтение не удалось, объект уже мог быть создан; проверьте его перед повтором.

Политику можно назначить пользователю или глобальной группе безопасности. Группы рассылки, универсальные и локальные группы домена не поддерживаются. Перед записью все желаемые субъекты разрешаются в DN по SAM или Name. При неизвестном, неподходящем или неоднозначном объекте план отклоняется. Для проверки результата назначения используйте [ad_user.resultant_password_policy](user.md).


```yaml
admins-pso:
  ad_fine_grained_password_policy.present:
    - settings:
        name: AdminsPolicy
        precedence: 10
        max_password_age: '42.00:00:00'
        subjects: ['LabPolicyUsers']
```

Ключ `name` — имя PSO в домене. Get/New/Set/Remove-ADFineGrainedPasswordPolicy; `precedence` (1…2147483647) обязателен для present. Интервалы — строки TimeSpan `[d.]hh:mm:ss[.fffffff]`, также целые дни (`'42'`), часы и минуты (`'1:30'`) или четыре компонента (`'1:02:03:04'`). Диапазон 0…10675199 дней. По умолчанию используется инвариантный формат. С `duration_format: dsc` строки разбирает TimeSpan.Parse в культуре процесса Windows; диапазон проверяется до записи. Чтение и сравнение по длительности в формате `c`, а не по исходной строке. Ограничения AD на комбинации полей и точность хранения проверяет сервер. `description`, `display_name` — строки с учётом регистра; `''` снимает атрибут через `-Clear`, при создании пустое поле не передаётся; `protected_from_accidental_deletion` — bool. `subjects` — точный набор sAMAccountName без учёта регистра и порядка (`subject_format: sam_account_name` по умолчанию); [] снимает все назначения, пропуск не меняет. Для режима DSC укажите `subject_format: name` также в `.get`: Name пользователя или группы разрешается в один DN в том же домене, пропуски и неоднозначность запрещены. После создания/обновления добавляются недостающие, затем снимаются лишние назначения через cmdlet-ы Subject. Нет транзакции: ошибка может оставить частичные изменения. Для `.absent` защищённой политики требуется `remove_protection: true`: сначала снимается защита. DSC делает это автоматически. `precedence` для чтения и удаления не передаётся. Новая политика без дополнительных настроек, как в примере DSC с defaults, получает значения `New-ADFineGrainedPasswordPolicy`; при обновлении пропущенные поля не сбрасываются.

## ADObjectPermissionEntry

```yaml
read-computers:
  ad_object_permission_entry.present:
    - settings:
        path: OU=Computers,DC=example,DC=test
        identity_reference: 'EXAMPLE\Auditors'
        access_control_type: Allow
        object_type: '00000000-0000-0000-0000-000000000000'
        active_directory_security_inheritance: Descendents
        inherited_object_type: computer
        active_directory_rights: [ReadProperty]
```

Ключ — все поля примера кроме прав. Get/Set-Acl на AD: (текущий домен), DN, NTAccount или SID, Allow/Deny, наследование All/Children/Descendents/None/SelfAndChildren. Типы — GUID либо lDAPDisplayName схемы, затем displayName расширенного права. Только явная ACE, не эффективные права. Непустой список флагов ActiveDirectoryRights обязателен для present (нет неявного GenericAll); сравнивается маска. Дрейф исправляется точной заменой этой записи, absent удаляет её независимо от маски. Задавайте `[GenericAll]` только явно, если требуется именно default DSC. На этапе плана моделируется изменение копии DACL, при записи проверяется, что .NET не изменил соседние правила и не потерял область. При `None` допустим только нулевой GUID наследуемого типа. В Windows PowerShell 5.1 `Get-Acl -LiteralPath` не находит даже существующую OU. Используется `-Path` с отказом для DN, содержащих звёздочку, вопросительный знак, квадратные скобки или обратный апостроф, на диске ActiveDirectory с корнем `//RootDSE/` (при отсутствии создаётся только в области процесса). Отсутствие целевого объекта для get/absent означает отсутствие ACE, для present — ошибку. Не допускайте конкурентных правок DACL: проверка соседей выполняется в памяти до Set-Acl и не обеспечивает блокировку.

## ADKDSKey

```yaml
forest-key:
  ad_kds_key.present:
    - settings:
        effective_time: '2035-01-01T13:00:00Z'
```

Ключ — момент UTC как в примере (по умолчанию `time_format: utc`, разрешено 1…7 цифр долей секунды перед `Z`). Для числовой местной даты DSC, например `'1/1/2030 13:00'`, передайте `time_format: local` во всех операциях: год из четырёх цифр, порядок по культуре Windows, местный часовой пояс, без переходных неоднозначных или несуществующих часов. С `time_format: dsc` используется DateTime.Parse в культуре процесса Windows. Неоднозначные часы перехода запрещены. Для стабильного ключа указывайте полные даты, предпочтительно UTC. Чтение всегда в UTC. Нужен модуль Kds; вне DC проверяется членство в Domain Admins текущего домена или Enterprise Admins корневого домена по SID в токене процесса. Проверка не гарантирует доступность cmdlet на конкретном сервере. Get-KdsRootKey → только effective_time, creation_time, key_id, distinguished_name. Если ключа нет, Add-KdsRootKey; существующий не ротируется. Для прошедшего времени или текущего момента нужно `allow_unsafe_effective_time: true`. Планируйте не менее 10 часов на репликацию, проверяется наличие, не готовность gMSA. `.absent` через Remove-ADObject; для последнего ключа обязательно `force_remove: true` (риск отказа gMSA). Повторяющийся KeyId или несколько ключей на выбранный момент — ошибка. Перед удалением повторно сверяются все идентификаторы и моменты; это не блокировка. Исключите одновременные операции в лесу.

Проверка — только автономные тесты с подменой команд. Реальные права, репликация, привязка параметров RSAT, Salt loader и работа на DC здесь не проверялись.
