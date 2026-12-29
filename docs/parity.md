# Поведение относительно ActiveDirectoryDsc

Исходный код: [ActiveDirectoryDsc](https://github.com/dsccommunity/ActiveDirectoryDsc/tree/aefea1eb339e7a33d93488a7609f3a33a31974fd).

Статусы относятся к реализации, а не к приёмке на контроллере домена. `implemented` — поведение отражено в коде; `partial` — есть различие или ограничение; `missing` — нет реализации. Количество полей не является процентом функционального паритета. Подробные основания — в [таблицах по семействам](parity/).

| Ресурс | Реализовано | Частично | Нет |
|---|---:|---:|---:|
|ADComputer|19|0|0|
|ADDomain|15|1|0|
|ADDomainController|17|0|0|
|ADDomainControllerProperties|2|0|0|
|ADDomainDefaultPasswordPolicy|12|0|0|
|ADDomainFunctionalLevel|2|0|0|
|ADDomainTrust|7|0|0|
|ADFineGrainedPasswordPolicy|16|2|0|
|ADForestFunctionalLevel|2|0|0|
|ADForestProperties|8|1|0|
|ADGroup|19|0|0|
|ADKDSKey|7|0|0|
|ADManagedServiceAccount|15|0|0|
|ADObjectEnabledState|5|0|0|
|ADObjectPermissionEntry|7|1|0|
|ADOptionalFeature|4|0|0|
|ADOrganizationalUnit|9|0|0|
|ADReadOnlyDomainControllerAccount|11|0|0|
|ADReplicationSite|4|0|0|
|ADReplicationSiteLink|10|0|0|
|ADReplicationSubnet|5|0|0|
|ADServicePrincipalName|3|0|0|
|ADUser|62|4|0|
|WaitForADDomain|6|1|0|

## Расхождения

- [ADDomain.SuppressReboot](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_ADDomain/MSFT_ADDomain.schema.mof#L16) → `suppress_reboot`: test_reboot_signal: false явно запрашивает рестарт у Salt, иначе подавлен; только сигнал для внешней оркестрации, не выполнение перезагрузки
- [ADFineGrainedPasswordPolicy.Ensure](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_ADFineGrainedPasswordPolicy/MSFT_ADFineGrainedPasswordPolicy.schema.mof#L9) → `ensure`: test_fine: New/Remove; защищённая PSO требует remove_protection вместо автоматического снятия
- [ADFineGrainedPasswordPolicy.ProtectedFromAccidentalDeletion](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_ADFineGrainedPasswordPolicy/MSFT_ADFineGrainedPasswordPolicy.schema.mof#L19) → `protected_from_accidental_deletion`: test_fine: New/Set; при absent снятие защиты только с remove_protection
- [ADForestProperties.TombStoneLifetime](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_ADForestProperties/MSFT_ADForestProperties.schema.mof#L9) → `tombstone_lifetime`: Get/Set-ADObject: сохранённые дни, только 2…2147483647; нет преобразования пустой строки в 0 как в тесте DSC
- [ADObjectPermissionEntry.ActiveDirectoryRights](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_ADObjectPermissionEntry/MSFT_ADObjectPermissionEntry.schema.mof#L7) → `active_directory_rights`: test_ace: точная замена маски с проверкой соседей; GenericAll DSC только явно
- [ADUser.Enabled](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_ADUser/MSFT_ADUser.schema.mof#L46) → `enabled`: New/Set-ADUser -Enabled; без указания создание включено только с паролем, существующих не включаем автоматически
- [ADUser.Password](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_ADUser/MSFT_ADUser.schema.mof#L6) → `password`: New-ADUser принимает секрет из Pillar; Set-ADAccountPassword только по версии, без проверки равенства пароля
- [ADUser.PasswordAuthentication](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_ADUser/MSFT_ADUser.schema.mof#L52) → `password_authentication`: Set-ADAccountPassword: Default либо -AuthType Negotiate для сброса, нет входа от имени пользователя как в DSC
- [ADUser.PasswordNeverResets](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_ADUser/MSFT_ADUser.schema.mof#L53) → `password_never_resets`: test_guarded_reset: по умолчанию true; false только с GUID, DC и версией pwdLastSet, не по сравнению пароля
- [WaitForADDomain.RestartCount](https://github.com/dsccommunity/ActiveDirectoryDsc/blob/aefea1eb339e7a33d93488a7609f3a33a31974fd/source/DSCResources/MSFT_WaitForADDomain/MSFT_WaitForADDomain.schema.mof#L8) → `restart_count`: test_restart_budget и test_restart_recovery: 0–10 запросов Salt, HKLM, сброс при успехе; только сигнал для внешней оркестрации, не выполнение перезагрузки
