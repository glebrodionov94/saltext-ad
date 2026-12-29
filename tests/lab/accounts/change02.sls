lab-pc:
  ad_computer.present:
    - settings:
        computer_name: sfxpc02
        domain_controller: dc01.saltlab.test
        enabled_on_creation: false
        description: Updated PC
lab-msa:
  ad_managed_service_account.present:
    - settings:
        service_account_name: sfxmsa02
        domain_controller: dc01.saltlab.test
        account_type: Standalone
        description: Updated MSA
