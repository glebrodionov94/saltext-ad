lab-enable:
  ad_object_enabled_state.present:
    - settings:
        identity: sfxpc02
        object_class: Computer
        enabled: true
        domain_controller: dc01.saltlab.test
lab-spn:
  ad_service_principal_name.present:
    - settings:
        service_principal_name: HTTP/sfxpc02.saltlab.test
        account: sfxpc02$
        domain_controller: dc01.saltlab.test
