"""Errores de proveedor traducidos a mensajes seguros en español.

Nunca se copia el texto de la excepción original: puede incluir cabeceras, URL o claves.
"""

from typing import Literal

# rate_limit: reintentar con espera · adjust: reintentar sin un parámetro rechazado
# invalid_json: el proveedor rechazó la salida del modelo · fatal: no reintentar
ErrorKind = Literal["rate_limit", "adjust", "invalid_json", "fatal"]


class ProviderError(Exception):
    def __init__(
        self, message: str, kind: ErrorKind = "fatal", retry_after: float | None = None
    ) -> None:
        super().__init__(message)
        self.message = message
        self.kind = kind
        self.retry_after = retry_after


_HTTP_MESSAGES = {
    400: "El proveedor rechazó la solicitud (400); revisa {model_var} y la configuración",
    401: "Clave rechazada por el proveedor (401); revisa {key_var} en .env",
    403: "Acceso denegado (403); revisa los permisos de {key_var}",
    404: "Modelo no disponible para esta cuenta; revisa {model_var}",
    413: "La solicitud supera el límite de tokens del proveedor (413); usa un archivo más pequeño",
    429: "Límite de solicitudes excedido (429); espera un momento o usa otro modelo",
    503: "Modelo saturado temporalmente, intenta otro modelo o reintenta",
    504: "El proveedor agotó su tiempo de espera (504); reintenta o usa otro modelo",
}


def http_error(
    status: int, model_var: str, key_var: str, retry_after: float | None = None
) -> ProviderError:
    template = _HTTP_MESSAGES.get(status, f"El proveedor devolvió el error HTTP {status}")
    message = template.format(model_var=model_var, key_var=key_var)
    return ProviderError(message, "rate_limit" if status == 429 else "fatal", retry_after)


def transport_error(error: Exception, timeout: float) -> ProviderError:
    """Clasifica fallos sin respuesta HTTP por el tipo de excepción (httpx, httpx2, SDK)."""
    name = type(error).__name__
    if "Timeout" in name:
        return ProviderError(
            f"Tiempo de espera agotado ({timeout:g} s); reintenta o sube LLM_TIMEOUT_SECONDS"
        )
    if "Connect" in name or "Network" in name:
        return ProviderError("No se pudo conectar con el proveedor; revisa la conexión a la red")
    return ProviderError(f"Error inesperado del cliente del proveedor ({name})")
