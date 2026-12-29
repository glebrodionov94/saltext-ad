lab-pc:
  ad_computer.absent:
    - settings:
        computer_name: sfxpc02
        domain_controller: dc01.saltlab.test
lab-msa:
  ad_managed_service_account.absent:
    - settings:
        service_account_name: sfxmsa02
        domain_controller: dc01.saltlab.test
