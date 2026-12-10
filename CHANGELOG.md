# Changelog

Todos los cambios relevantes de este proyecto se documentan en este fichero.

El formato se basa en [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/)
y el proyecto sigue [Versionado Semántico](https://semver.org/lang/es/).

## [Unreleased]

### Añadido

- Aprobación manual de certificados (CS-407): los certificados de `approved_certificates` se aceptan
  para la organización aprobada como alternativa a la validación eIDAS, sin consultar EU DSS, en
  todos los perfiles. Nunca se marcan como eIDAS. Antes de desplegar hay que revisar y volver a
  aprobar las filas existentes de `approved_certificates` (ver README).
- El formulario del contrato pide el nombre del representante cuando el certificado no lo incluye.
- `approved_certificates` admite `serial_number`, `given_name` y `surname` opcionales, verificados por
  ISBE en la aprobación. Solo completan los atributos que le faltan al certificado, tal como se
  introducen, y permiten emitir `user_identifier` y el nombre del representante en los tokens. Un
  valor distinto del que trae el certificado rechaza la aprobación, y cambiarlos invalida los procesos
  y sesiones SSO que usaban los anteriores.
- Sellos de Alastria cedidos (ISBECORE-568): un sello cualificado de Alastria cuyo CN sigue el
  formato de los certificados de representante, `<número> <NOMBRE> (R: <identificador>)`, registra a
  la organización de `(R: …)` (`VATFR-FR…`, `NTRDE-HRB…`) y no a Alastria. La persona del CN es
  informativa: su nombre rellena el representante del formulario, que pide además el nombre de la
  organización. Activo por defecto en `local` e `isbe-dev`; se configura con `CEDED_SEAL_HOLDER_ORG_ID` y
  `CEDED_SEAL_POLICY_OIDS` (ver README).
  Ningún atributo de Alastria identifica al beneficiario:
  - `user_identifier`, `serial_number`, `mandatee.id` y `mandatee.employeeId` llevan el identificador
    del beneficiario, no el NIF de Alastria.
  - `organization` y `name` llevan el nombre registrado.
  - El sujeto del sello se conserva sin cambios como evidencia, y los tokens lo indican con
    `ceded_seal` y `certificate_holder`.
  - El formulario no rellena la dirección de Alastria.
- Identificador canónico de los sellos cedidos (ISBECORE-568, ISBECORE-421): el identificador de
  `(R: …)` se convierte en una única forma canónica (`orgid.Canonical`) antes de llegar al registro, el
  contrato, los tokens, Management, TMF y el Issuer. Se acepta cualquier número oficial tal como lo
  escriba el prestador, sin validarlo contra un formato nacional, y las distintas formas de escribir
  una misma organización (`vates-ESB90000006`, `ES:VAT-B90000006`, `VATFR-12345678901`,
  `VATFR-FR12345678901`) dan el mismo identificador, DID y organización de TMF. El identificador lleva
  siempre un único guion seguido de una letra, como exige el firmante de DID
  (`isbe-identity-did-signer`): los números de IVA que empiezan por dígito se escriben con su prefijo
  de país (`VATFR-FR12345678901`), y los demás identificadores sin letra tras el guion
  (`NTRNL-12345678`) se rechazan. Solo se rechaza además lo que obligaría a adivinar: identificadores
  sin prefijo ETSI o con un país inexistente. Los certificados ordinarios y los aprobados manualmente
  no cambian.

### Cambiado

- **Cambio incompatible:** el certificado de cliente se lee solo de la cabecera
  `tls-client-certificate`. Ya no se lee `X-Amzn-Mtls-Clientcert`: un despliegue cuyo proxy solo
  envíe esa cabecera deja de autenticar certificados (también en administración) hasta que el
  proxy envíe el certificado en `tls-client-certificate`.
- Los pasos posteriores del flujo y la emisión de tokens exigen que CertAuth haya aceptado el
  certificado y que el flujo haya terminado.
- El identificador de organización del contrato procede siempre del certificado (o de su aprobación).
- Al retirar una aprobación o caducar el certificado, su sesión SSO deja de reutilizarse y los
  procesos de autenticación abiertos no pueden continuar ni obtener tokens.
- Un certificado sin `organizationIdentifier` ni `serialNumber` y sin aprobación manual muestra el
  mensaje «Certificado no autorizado» (también en inglés); el detalle técnico queda en los logs.

## [1.0.0]

Primera versión etiquetada.
