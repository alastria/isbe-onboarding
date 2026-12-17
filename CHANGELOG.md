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
- Vista previa del contrato en PDF antes de firmar (ISBEMAIN-115): el paso de revisión tiene el botón
  «Ver PDF del contrato», que abre en otra pestaña, sin caché, el PDF del contrato marco y de los
  anexos elegidos (`POST /contract-preview`). Exige el certificado aceptado, el email verificado y el
  contrato revisado. El PDF se genera una vez y se guarda solo en memoria, en el proceso de
  autenticación, hasta que se acepta o caduca.

### Cambiado

- Al aceptar el contrato se sella, se archiva y se envía el mismo PDF de la vista previa, generado a
  partir de los datos revisados que guarda el servidor. Si los datos enviados no son los revisados
  (por ejemplo, el contrato se revisó después con otros datos en otra pestaña), la aceptación se
  rechaza con 409 y se muestra de nuevo el contrato revisado.
- La generación del PDF con WeasyPrint tiene un tiempo máximo de 30 s y un límite de 4 generaciones
  simultáneas.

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
