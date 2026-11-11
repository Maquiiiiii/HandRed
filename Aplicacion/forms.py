"""
Formularios de validación rigurosa de la aplicación HandRed (Seguridad y RBAC).
Implementa:
- Validadores con expresiones regulares (`RegexValidator`) y métodos `clean_<campo>` estrictos:
  * Teléfono chileno (nacional e internacional con/sin espacios) y normalización E.164 (`+569XXXXXXXX`).
  * Nombres y Apellidos (exclusivamente alfabeto español con tildes, diéresis, ñ y espacios simples;
    rechazo total de emojis, números, símbolos matemáticos, glifos y caracteres de control).
  * Contraseña (exclusivamente ASCII imprimible estándar y símbolos de puntuación seguros;
    prohibición de emojis, caracteres Unicode invisibles/de ancho cero y aplicación de validadores
    nativos de longitud y complejidad de Django Auth).
- FormularioLogin (`AuthenticationForm` nativo de Django).
- FormularioRegistroDonante (Registro público exclusivo para rol DONANTE, sin selector de rol).
- FormularioUsuarioPrivilegiado y FormularioEdicionUsuario (Creación y edición de usuarios).
- FormUbicacion, FormCatastrofe, FormDonacion y FormCentroAcopio.
"""

import re
import unicodedata
from decimal import Decimal
from django import forms
from django.contrib.auth.models import User
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.validators import RegexValidator
from .models import (
    Ubicacion,
    CentroAcopio,
    Catastrofe,
    Donacion,
    Perfil,
    Usuario,
    validador_rut,
    validador_telefono,
    validador_nombre_espanol,
    validador_password_ascii,
    normalizar_telefono_chileno,
)

# ==============================================================================
# EXPRESIONES REGULARES Y FUNCIONES DE VALIDACIÓN ESTRICTA DE SEGURIDAD
# ==============================================================================

PATRON_TELEFONO_CHILENO = re.compile(r'^(?:\+?56 *)?[2-9](?: *[0-9]){8}$')
PATRON_NOMBRE_ESPANOL = re.compile(r'^[A-Za-zÁÉÍÓÚáéíóúÑñÜü]+(?: [A-Za-zÁÉÍÓÚáéíóúÑñÜü]+)*$')
PATRON_PASSWORD_ASCII = re.compile(r'^[A-Za-z0-9@$!%*?&._\-#^+=~/:;,<>(){}\[\]|\\\'\"`]+$')
PATRON_USERNAME_SEGURO = re.compile(r'^[A-Za-z0-9._\-]+$')

CARACTERES_INVISIBLES_PROHIBIDOS = {
    '\u200b',  # Zero-width space
    '\u200c',  # Zero-width non-joiner
    '\u200d',  # Zero-width joiner
    '\u200e',  # Left-to-right mark
    '\u200f',  # Right-to-left mark
    '\u2060',  # Word joiner
    '\ufeff',  # Zero-width no-break space (BOM)
    '\u00a0',  # Non-breaking space
    '\u202a', '\u202b', '\u202c', '\u202d', '\u202e',  # Bidi overrides
}

validador_username_ascii = RegexValidator(
    regex=r'^[A-Za-z0-9._\-]+$',
    message='El nombre de usuario solo puede contener letras ASCII (sin tildes), números, puntos, guiones y guiones bajos.'
)


def _contiene_caracteres_control_o_invisibles(texto):
    """Detecta caracteres de control ASCII/Unicode o caracteres invisibles de ancho cero."""
    for ch in texto:
         code = ord(ch)
         if code < 32 or 127 <= code <= 159:
             return True
         if ch in CARACTERES_INVISIBLES_PROHIBIDOS:
             return True
         categoria = unicodedata.category(ch)
         if categoria in ('Cc', 'Cf', 'Cs', 'Co', 'Cn'):
             return True
    return False


def validar_nombre_espanol_estricto(valor, etiqueta="El nombre"):
    """
    Valida que Nombres/Apellidos contengan únicamente caracteres alfabéticos del
    español (incluyendo tildes, diéresis y ñ) y espacios simples.
    Rechaza números, emojis, iconos, símbolos matemáticos, caracteres de control
    y espacios múltiples consecutivos.
    """
    if valor is None:
        raise forms.ValidationError(f'{etiqueta} es obligatorio.')

    texto_crudo = str(valor)
    if _contiene_caracteres_control_o_invisibles(texto_crudo):
        raise forms.ValidationError(
            f'{etiqueta} contiene caracteres de control o invisibles no permitidos.'
        )

    limpio = texto_crudo.strip(' ')
    if not limpio:
        raise forms.ValidationError(f'{etiqueta} no puede estar vacío.')

    if '  ' in limpio:
        raise forms.ValidationError(
            f'{etiqueta} solo debe contener espacios simples entre palabras (sin espacios dobles).'
        )

    if not PATRON_NOMBRE_ESPANOL.fullmatch(limpio):
        raise forms.ValidationError(
            f'{etiqueta} solo admite letras del alfabeto español (incluyendo tildes, diéresis y ñ) '
            f'y espacios simples. No se permiten números, símbolos, iconos ni emojis.'
        )

    if len(limpio) < 2:
        raise forms.ValidationError(f'{etiqueta} debe tener al menos 2 caracteres alfabéticos.')

    return limpio


def validar_y_normalizar_telefono_chileno(valor, obligatorio=False):
    """
    Valida números telefónicos chilenos nacionales e internacionales con o sin
    código de país (+56 / 56) y con o sin espacios:
    Ejemplos válidos: '+569 1204 2510', '950541083', '+56 9 5054 1083', '+56912345678'.
    Rechaza letras, símbolos extraños, guiones, emojis o caracteres de control,
    y normaliza el resultado a formato E.164 (+569XXXXXXXX).
    """
    if valor is None:
        if obligatorio:
            raise forms.ValidationError('El número de teléfono es obligatorio.')
        return ''

    texto_crudo = str(valor)
    if _contiene_caracteres_control_o_invisibles(texto_crudo):
        raise forms.ValidationError(
            'El teléfono contiene caracteres de control o Unicode invisibles no permitidos.'
        )

    limpio = texto_crudo.strip(' ')
    if not limpio:
        if obligatorio:
            raise forms.ValidationError('El número de teléfono es obligatorio.')
        return ''

    # Verificar que solo existan dígitos ASCII, espacios simples y opcionalmente '+' al inicio
    for ch in limpio:
        if ch not in '0123456789+ ':
            raise forms.ValidationError(
                'El teléfono contiene caracteres inválidos. No se permiten letras, símbolos extraños ni emojis.'
            )

    if not PATRON_TELEFONO_CHILENO.fullmatch(limpio):
        raise forms.ValidationError(
            'Formato de teléfono chileno inválido. Ejemplos permitidos: '
            '+569 1204 2510, 950541083, +56 9 5054 1083 o +56912345678.'
        )

    return normalizar_telefono_chileno(limpio)


def validar_password_ascii_y_complejidad(password, username='', nombres='', apellidos='', email='', user_instance=None):
    """
    Valida que la contraseña:
    1. Contenga exclusivamente caracteres ASCII imprimibles estándar (alfanuméricos y
       símbolos de puntuación como @$!%*?&._-).
    2. Prohíba estrictamente emojis, espacios, caracteres de control, caracteres Unicode
       invisibles o de ancho cero y glifos raros.
    3. Cumpla los validadores nativos de longitud y complejidad de Django (`validate_password`).
    """
    if not password:
        raise forms.ValidationError('Debe ingresar una contraseña.')

    texto_pwd = str(password)

    if _contiene_caracteres_control_o_invisibles(texto_pwd):
        raise forms.ValidationError(
            'La contraseña contiene caracteres de control, invisibles o de ancho cero prohibidos.'
        )

    if any(ord(c) < 33 or ord(c) > 126 for c in texto_pwd):
        raise forms.ValidationError(
            'La contraseña solo puede contener caracteres ASCII imprimibles estándar '
            '(sin espacios, emojis, tildes ni glifos Unicode).'
        )

    if not PATRON_PASSWORD_ASCII.fullmatch(texto_pwd):
        raise forms.ValidationError(
            'La contraseña contiene caracteres no permitidos. Use únicamente letras ASCII, '
            'números y símbolos estándar (@$!%*?&._-).'
        )

    if len(texto_pwd) < 8:
        raise forms.ValidationError('La contraseña debe tener una longitud mínima de 8 caracteres.')

    # Aplicar validadores nativos de longitud y complejidad de Django Auth
    usuario_eval = user_instance or User(
        username=username or '',
        first_name=nombres or '',
        last_name=apellidos or '',
        email=email or '',
    )
    try:
        validate_password(texto_pwd, user=usuario_eval)
    except DjangoValidationError as exc:
        raise forms.ValidationError(list(exc.messages))

    return texto_pwd

REGIONES_CHILE = [
    ('', 'Seleccione una región...'),
    ('Arica y Parinacota', 'Arica y Parinacota'),
    ('Tarapacá', 'Tarapacá'),
    ('Antofagasta', 'Antofagasta'),
    ('Atacama', 'Atacama'),
    ('Coquimbo', 'Coquimbo'),
    ('Valparaíso', 'Valparaíso'),
    ('Metropolitana de Santiago', 'Metropolitana de Santiago'),
    ('Libertador General Bernardo O\'Higgins', 'Libertador General Bernardo O\'Higgins'),
    ('Maule', 'Maule'),
    ('Ñuble', 'Ñuble'),
    ('Biobío', 'Biobío'),
    ('La Araucanía', 'La Araucanía'),
    ('Los Ríos', 'Los Ríos'),
    ('Los Lagos', 'Los Lagos'),
    ('Aysén del General Carlos Ibáñez del Campo', 'Aysén del General Carlos Ibáñez del Campo'),
    ('Magallanes y de la Antártica Chilena', 'Magallanes y de la Antártica Chilena'),
]

COMUNAS_POR_REGION = {
    "Arica y Parinacota": [
        "Arica", "Camarones", "General Lagos", "Putre"
    ],
    "Tarapacá": [
        "Alto Hospicio", "Camiña", "Colchane", "Huara", "Iquique", "Pica", "Pozo Almonte"
    ],
    "Antofagasta": [
        "Antofagasta", "Calama", "María Elena", "Mejillones", "Ollagüe", "San Pedro de Atacama", "Sierra Gorda", "Taltal", "Tocopilla"
    ],
    "Atacama": [
        "Alto del Carmen", "Caldera", "Chañaral", "Copiapó", "Diego de Almagro", "Freirina", "Huasco", "Tierra Amarilla", "Vallenar"
    ],
    "Coquimbo": [
        "Andacollo", "Canela", "Combarbalá", "Coquimbo", "Illapel", "La Higuera", "La Serena", "Los Vilos", "Monte Patria", "Ovalle", "Paihuano", "Punitaqui", "Río Hurtado", "Salamanca", "Vicuña"
    ],
    "Valparaíso": [
        "Algarrobo", "Cabildo", "Calera", "Calle Larga", "Cartagena", "Casablanca", "Catemu", "Concón", "El Quisco", "El Tabo", "Hijuelas", "Isla de Pascua", "Juan Fernández", "La Cruz", "La Ligua", "Limache", "Llay-Llay", "Los Andes", "Nogales", "Olmué", "Panquehue", "Papudo", "Petorca", "Puchuncaví", "Putaendo", "Quillota", "Quilpué", "Quintero", "Rinconada", "San Antonio", "San Esteban", "San Felipe", "Santa María", "Santo Domingo", "Valparaíso", "Villa Alemana", "Viña del Mar", "Zapallar"
    ],
    "Metropolitana de Santiago": [
        "Alhué", "Buin", "Calera de Tango", "Cerrillos", "Cerro Navia", "Colina", "Conchalí", "Curacaví", "El Bosque", "El Monte", "Estación Central", "Huechuraba", "Independencia", "Isla de Maipo", "La Cisterna", "La Florida", "La Granja", "La Pintana", "La Reina", "Lampa", "Las Condes", "Lo Barnechea", "Lo Espejo", "Lo Prado", "Macul", "Maipú", "María Pinto", "Melipilla", "Ñuñoa", "Padre Hurtado", "Paine", "Pedro Aguirre Cerda", "Peñaflor", "Peñalolén", "Pirque", "Providencia", "Pudahuel", "Puente Alto", "Quilicura", "Quinta Normal", "Recoleta", "Renca", "San Bernardo", "San Joaquín", "San José de Maipo", "San Miguel", "San Pedro", "San Ramón", "Santiago", "Talagante", "Tiltil", "Vitacura"
    ],
    "Libertador General Bernardo O'Higgins": [
        "Chépica", "Chimbarongo", "Codegua", "Coinco", "Coltauco", "Doñihue", "Graneros", "La Estrella", "Las Cabras", "Litueche", "Lolol", "Machalí", "Malloa", "Marchihue", "Mostazal", "Nancagua", "Navidad", "Olivar", "Palmilla", "Paredones", "Peralillo", "Peumo", "Pichidegua", "Pichilemu", "Placilla", "Pumanque", "Quinta de Tilcoco", "Rancagua", "Rengo", "Requínoa", "San Fernando", "San Vicente", "Santa Cruz"
    ],
    "Maule": [
        "Cauquenes", "Chanco", "Colbún", "Constitución", "Curepto", "Curicó", "Empedrado", "Hualañé", "Licantén", "Linares", "Longaví", "Maule", "Molina", "Parral", "Pelarco", "Pelluhue", "Pencahue", "Rauco", "Retiro", "Río Claro", "Romeral", "Sagrada Familia", "San Clemente", "San Javier", "San Rafael", "Talca", "Teno", "Vichuquén", "Villa Alegre", "Yerbas Buenas"
    ],
    "Ñuble": [
        "Bulnes", "Chillán", "Chillán Viejo", "Cobquecura", "Coelemu", "Coihueco", "El Carmen", "Ninhue", "Ñiquén", "Pemuco", "Pinto", "Portezuelo", "Quillón", "Quirihue", "Ránquil", "San Carlos", "San Fabián", "San Ignacio", "San Nicolás", "Treguaco", "Yungay"
    ],
    "Biobío": [
        "Alto Biobío", "Antuco", "Arauco", "Cabrero", "Cañete", "Chiguayante", "Concepción", "Contulmo", "Coronel", "Curanilahue", "Florida", "Hualpén", "Hualqui", "Laja", "Lebu", "Los Álamos", "Los Ángeles", "Lota", "Mulchén", "Nacimiento", "Negrete", "Penco", "Quilaco", "Quilleco", "San Pedro de la Paz", "San Rosendo", "Santa Bárbara", "Santa Juana", "Talcahuano", "Tirúa", "Tomé", "Tucapel", "Yumbel"
    ],
    "La Araucanía": [
        "Angol", "Carahue", "Cholchol", "Collipulli", "Cunco", "Curacautín", "Curarrehue", "Ercilla", "Freire", "Galvarino", "Gorbea", "Lautaro", "Loncoche", "Lonquimay", "Los Sauces", "Lumaco", "Melipeuco", "Nueva Imperial", "Padre Las Casas", "Perquenco", "Pitrufquén", "Pucón", "Purén", "Renaico", "Saavedra", "Temuco", "Teodoro Schmidt", "Toltén", "Traiguén", "Victoria", "Vilcún", "Villarrica"
    ],
    "Los Ríos": [
        "Corral", "Futrono", "La Unión", "Lago Ranco", "Lanco", "Los Lagos", "Máfil", "Mariquina", "Paillaco", "Panguipulli", "Río Bueno", "Valdivia"
    ],
    "Los Lagos": [
        "Ancud", "Calbuco", "Castro", "Chaitén", "Chonchi", "Cochamó", "Curaco de Vélez", "Dalcahue", "Fresia", "Frutillar", "Futaleufú", "Hualaihué", "Llanquihue", "Los Muermos", "Maullín", "Osorno", "Palena", "Puerto Montt", "Puerto Octay", "Puerto Varas", "Puqueldón", "Purranque", "Puyehue", "Queilén", "Quellón", "Quemchi", "Quinchao", "Río Negro", "San Juan de la Costa", "San Pablo"
    ],
    "Aysén del General Carlos Ibáñez del Campo": [
        "Aysén", "Chile Chico", "Cisnes", "Cochrane", "Coyhaique", "Guaitecas", "Lago Verde", "O'Higgins", "Río Ibáñez", "Tortel"
    ],
    "Magallanes y de la Antártica Chilena": [
        "Antártica", "Cabo de Hornos", "Laguna Blanca", "Natales", "Porvenir", "Primavera", "Punta Arenas", "Río Verde", "San Gregorio", "Timaukel", "Torres del Paine"
    ]
}


def normalizar_region(valor):
    """Normaliza nombres previos guardados en la BD (ej: 'Región del Maule' a 'Maule')."""
    if not valor:
        return valor
    for clave, etiqueta in REGIONES_CHILE:
        if valor == clave:
            return clave
    limpio = valor.replace('Región de ', '').replace('Región del ', '').replace('Región ', '').strip()
    for clave, etiqueta in REGIONES_CHILE:
        if clave and (clave in valor or limpio in clave or clave in limpio):
            return clave
    return valor


class FormularioLogin(AuthenticationForm):
    """
    Formulario de autenticación nativo de Django (`AuthenticationForm`)
    personalizado para la interfaz de acceso de HandRed.
    """
    username = forms.CharField(
        label="Nombre de usuario",
        max_length=150,
        widget=forms.TextInput(attrs={
            'id': 'id_username',
            'placeholder': 'Ingresa tu usuario...',
            'autocomplete': 'username',
            'autofocus': True,
        })
    )
    password = forms.CharField(
        label="Contraseña",
        strip=False,
        widget=forms.PasswordInput(attrs={
            'id': 'id_password',
            'placeholder': '••••••••',
            'autocomplete': 'current-password',
        })
    )


class FormularioRegistroDonante(forms.Form):
    """
    Formulario de registro público con validaciones estrictas de seguridad.
    Por regla de negocio y seguridad (RBAC), NO expone selector de rol:
    asigna única y exclusivamente el perfil de 'DONANTE'.
    """
    username = forms.CharField(
        label="Nombre de usuario",
        max_length=150,
        strip=False,
        validators=[validador_username_ascii],
        widget=forms.TextInput(attrs={
            'placeholder': 'Ej: marcela_solidaria',
            'autocomplete': 'username',
        })
    )
    nombres = forms.CharField(
        label="Nombres",
        max_length=100,
        strip=False,
        validators=[validador_nombre_espanol],
        widget=forms.TextInput(attrs={'placeholder': 'Ej: Marcela Andrea'})
    )
    apellidos = forms.CharField(
        label="Apellidos",
        max_length=100,
        strip=False,
        validators=[validador_nombre_espanol],
        widget=forms.TextInput(attrs={'placeholder': 'Ej: Soto Valdés'})
    )
    email = forms.EmailField(
        label="Correo electrónico",
        max_length=150,
        widget=forms.EmailInput(attrs={'placeholder': 'marcela@ejemplo.cl'})
    )
    rut = forms.CharField(
        label="RUT",
        max_length=20,
        required=False,
        validators=[validador_rut],
        widget=forms.TextInput(attrs={'placeholder': '18.234.567-8'})
    )
    telefono = forms.CharField(
        label="Teléfono de contacto",
        max_length=20,
        required=False,
        strip=False,
        validators=[validador_telefono],
        widget=forms.TextInput(attrs={'placeholder': '+56 9 8765 4321'})
    )
    password = forms.CharField(
        label="Contraseña",
        min_length=8,
        strip=False,
        validators=[validador_password_ascii],
        widget=forms.PasswordInput(attrs={'placeholder': 'Mínimo 8 caracteres ASCII seguros'})
    )
    password_confirm = forms.CharField(
        label="Confirmar contraseña",
        min_length=8,
        strip=False,
        validators=[validador_password_ascii],
        widget=forms.PasswordInput(attrs={'placeholder': 'Repite tu contraseña'})
    )

    def clean_username(self):
        raw_username = self.cleaned_data.get('username', '')
        if _contiene_caracteres_control_o_invisibles(raw_username):
            raise forms.ValidationError('El nombre de usuario contiene caracteres de control o invisibles no permitidos.')
        username = raw_username.strip(' ')
        if not PATRON_USERNAME_SEGURO.fullmatch(username):
            raise forms.ValidationError(
                'El nombre de usuario solo puede contener letras ASCII, números, puntos, guiones y guiones bajos.'
            )
        if User.objects.filter(username__iexact=username).exists() or Usuario.objects.filter(username__iexact=username).exists():
            raise forms.ValidationError('Este nombre de usuario ya está registrado.')
        return username

    def clean_nombres(self):
        return validar_nombre_espanol_estricto(self.cleaned_data.get('nombres'), etiqueta="El campo Nombres")

    def clean_apellidos(self):
        return validar_nombre_espanol_estricto(self.cleaned_data.get('apellidos'), etiqueta="El campo Apellidos")

    def clean_email(self):
        email = self.cleaned_data['email'].strip().lower()
        if User.objects.filter(email__iexact=email).exists() or Usuario.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError('Este correo electrónico ya se encuentra asociado a una cuenta.')
        return email

    def clean_telefono(self):
        return validar_y_normalizar_telefono_chileno(self.cleaned_data.get('telefono'), obligatorio=False)

    def clean_password(self):
        password = self.cleaned_data.get('password', '')
        return validar_password_ascii_y_complejidad(
            password,
            username=self.data.get('username', ''),
            nombres=self.data.get('nombres', ''),
            apellidos=self.data.get('apellidos', ''),
            email=self.data.get('email', ''),
        )

    def clean_password_confirm(self):
        password_confirm = self.cleaned_data.get('password_confirm', '')
        if _contiene_caracteres_control_o_invisibles(password_confirm) or any(ord(c) < 33 or ord(c) > 126 for c in password_confirm):
            raise forms.ValidationError(
                'La confirmación de contraseña contiene caracteres no permitidos (use solo ASCII imprimible).'
            )
        return password_confirm

    def clean(self):
        cleaned = super().clean()
        p1 = cleaned.get('password')
        p2 = cleaned.get('password_confirm')
        if p1 and p2 and p1 != p2:
            self.add_error('password_confirm', 'Las contraseñas no coinciden.')
        return cleaned


class FormularioUsuarioPrivilegiado(forms.Form):
    """
    Formulario exclusivo para el rol ADMINISTRADOR que permite crear o editar
    usuarios y asignar perfiles privilegiados (COORDINADOR, TRANSPORTISTA, ADMINISTRADOR, DONANTE)
    con validaciones estrictas de nombre, apellido, teléfono y contraseña.
    """
    username = forms.CharField(
        label="Nombre de usuario",
        max_length=150,
        strip=False,
        validators=[validador_username_ascii],
        widget=forms.TextInput(attrs={'class': 'input', 'placeholder': 'Ej: transportista_sur'})
    )
    nombres = forms.CharField(
        label="Nombres",
        max_length=100,
        strip=False,
        validators=[validador_nombre_espanol],
        widget=forms.TextInput(attrs={'class': 'input', 'placeholder': 'Nombres (solo letras del español)'})
    )
    apellidos = forms.CharField(
        label="Apellidos",
        max_length=100,
        strip=False,
        validators=[validador_nombre_espanol],
        widget=forms.TextInput(attrs={'class': 'input', 'placeholder': 'Apellidos (solo letras del español)'})
    )
    email = forms.EmailField(
        label="Correo electrónico",
        max_length=150,
        widget=forms.EmailInput(attrs={'class': 'input', 'placeholder': 'usuario@handred.cl'})
    )
    telefono = forms.CharField(
        label="Teléfono de contacto",
        max_length=20,
        required=False,
        strip=False,
        validators=[validador_telefono],
        widget=forms.TextInput(attrs={'class': 'input', 'placeholder': '+569 1204 2510 o 950541083'})
    )
    rol = forms.ChoiceField(
        label="Rol del Sistema a Asignar",
        choices=Perfil.ROL_PERFIL_CHOICES,
        widget=forms.Select(attrs={'class': 'input'})
    )
    organizacion = forms.CharField(
        label="Organización / Flota / Entidad",
        max_length=150,
        required=False,
        widget=forms.TextInput(attrs={'class': 'input', 'placeholder': 'Ej: Logística Austral / Centro Municipal'})
    )
    password = forms.CharField(
        label="Contraseña Inicial",
        min_length=8,
        strip=False,
        validators=[validador_password_ascii],
        widget=forms.PasswordInput(attrs={'class': 'input', 'placeholder': 'Contraseña segura ASCII (mín. 8 caracteres)'})
    )

    def clean_username(self):
        raw_username = self.cleaned_data.get('username', '')
        if _contiene_caracteres_control_o_invisibles(raw_username):
            raise forms.ValidationError('El nombre de usuario contiene caracteres de control o invisibles no permitidos.')
        username = raw_username.strip(' ')
        if not PATRON_USERNAME_SEGURO.fullmatch(username):
            raise forms.ValidationError(
                'El nombre de usuario solo puede contener letras ASCII, números, puntos, guiones y guiones bajos.'
            )
        return username

    def clean_nombres(self):
        return validar_nombre_espanol_estricto(self.cleaned_data.get('nombres'), etiqueta="El campo Nombres")

    def clean_apellidos(self):
        return validar_nombre_espanol_estricto(self.cleaned_data.get('apellidos'), etiqueta="El campo Apellidos")

    def clean_email(self):
        return self.cleaned_data['email'].strip().lower()

    def clean_telefono(self):
        return validar_y_normalizar_telefono_chileno(self.cleaned_data.get('telefono'), obligatorio=False)

    def clean_password(self):
        password = self.cleaned_data.get('password', '')
        return validar_password_ascii_y_complejidad(
            password,
            username=self.data.get('username', ''),
            nombres=self.data.get('nombres', ''),
            apellidos=self.data.get('apellidos', ''),
            email=self.data.get('email', ''),
        )


class FormularioEdicionUsuario(forms.Form):
    """
    Formulario para la edición de usuarios existentes con las mismas
    validaciones estrictas de Nombre, Apellido, Teléfono y Contraseña opcional.
    """
    nombres = forms.CharField(
        label="Nombres",
        max_length=100,
        strip=False,
        validators=[validador_nombre_espanol],
        widget=forms.TextInput(attrs={'class': 'input', 'placeholder': 'Nombres'})
    )
    apellidos = forms.CharField(
        label="Apellidos",
        max_length=100,
        strip=False,
        validators=[validador_nombre_espanol],
        widget=forms.TextInput(attrs={'class': 'input', 'placeholder': 'Apellidos'})
    )
    email = forms.EmailField(
        label="Correo electrónico",
        max_length=150,
        widget=forms.EmailInput(attrs={'class': 'input', 'placeholder': 'correo@handred.cl'})
    )
    telefono = forms.CharField(
        label="Teléfono de contacto",
        max_length=20,
        required=False,
        strip=False,
        validators=[validador_telefono],
        widget=forms.TextInput(attrs={'class': 'input', 'placeholder': '+569 1204 2510'})
    )
    rol = forms.ChoiceField(
        label="Rol del Sistema",
        choices=Perfil.ROL_PERFIL_CHOICES,
        required=False,
        widget=forms.Select(attrs={'class': 'input'})
    )
    password = forms.CharField(
        label="Nueva Contraseña (opcional)",
        required=False,
        strip=False,
        widget=forms.PasswordInput(attrs={'class': 'input', 'placeholder': 'Dejar en blanco para mantener actual'})
    )

    def __init__(self, *args, user_instance=None, **kwargs):
        self.user_instance = user_instance
        super().__init__(*args, **kwargs)

    def clean_nombres(self):
        return validar_nombre_espanol_estricto(self.cleaned_data.get('nombres'), etiqueta="El campo Nombres")

    def clean_apellidos(self):
        return validar_nombre_espanol_estricto(self.cleaned_data.get('apellidos'), etiqueta="El campo Apellidos")

    def clean_email(self):
        email = self.cleaned_data['email'].strip().lower()
        qs = User.objects.filter(email__iexact=email)
        if self.user_instance and self.user_instance.pk:
            qs = qs.exclude(pk=self.user_instance.pk)
        if qs.exists():
            raise forms.ValidationError('Este correo electrónico ya está registrado por otro usuario.')
        return email

    def clean_telefono(self):
        return validar_y_normalizar_telefono_chileno(self.cleaned_data.get('telefono'), obligatorio=False)

    def clean_password(self):
        password = self.cleaned_data.get('password', '')
        if not password:
            return ''
        return validar_password_ascii_y_complejidad(
            password,
            username=self.user_instance.username if self.user_instance else '',
            nombres=self.data.get('nombres', ''),
            apellidos=self.data.get('apellidos', ''),
            email=self.data.get('email', ''),
            user_instance=self.user_instance,
        )


class FormUbicacion(forms.ModelForm):
    """
    Formulario basado en el modelo Ubicacion utilizando ModelForm.
    Incluye validación cruzada Región-Comuna y verificación de duplicados.
    """
    region = forms.ChoiceField(
        choices=REGIONES_CHILE,
        label='Región',
        widget=forms.Select(attrs={'class': 'input', 'id': 'id_region'}),
        help_text='Seleccione la región donde opera el centro de acopio.'
    )

    comuna = forms.CharField(
        label='Comuna',
        widget=forms.Select(attrs={
            'class': 'input',
            'id': 'id_comuna',
            'disabled': 'disabled'
        }),
        help_text='Comuna específica dentro de la región seleccionada.'
    )

    class Meta:
        model = Ubicacion
        fields = ['region', 'comuna']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        if self.data and self.data.get('region'):
            region_seleccionada = self.data.get('region')
            if region_seleccionada in COMUNAS_POR_REGION:
                comunas = COMUNAS_POR_REGION[region_seleccionada]
                self.fields['comuna'].widget.choices = [
                    ('', 'Seleccione una comuna...')
                ] + [(c, c) for c in comunas]
                self.fields['comuna'].widget.attrs.pop('disabled', None)

        elif self.instance and self.instance.pk and self.instance.region:
            region_actual = normalizar_region(self.instance.region)
            comuna_actual = self.instance.comuna
            self.initial['region'] = region_actual
            self.initial['comuna'] = comuna_actual

            if region_actual in COMUNAS_POR_REGION:
                comunas = COMUNAS_POR_REGION[region_actual]
                self.fields['comuna'].widget.choices = [
                    ('', 'Seleccione una comuna...')
                ] + [(c, c) for c in comunas]
                self.fields['comuna'].widget.attrs.pop('disabled', None)
        else:
            self.fields['comuna'].widget.choices = [
                ('', 'Seleccione primero una región...')
            ]
            self.fields['comuna'].widget.attrs['disabled'] = 'disabled'

    def clean(self):
        cleaned_data = super().clean()
        region = cleaned_data.get('region')
        comuna = cleaned_data.get('comuna')

        if not region:
            self.add_error('region', 'Debe seleccionar una región.')
            return cleaned_data

        if not comuna:
            self.add_error('comuna', 'Debe seleccionar una comuna.')
            return cleaned_data

        if region not in COMUNAS_POR_REGION:
            self.add_error('region', 'La región seleccionada no es válida.')
            return cleaned_data

        comunas_validas = COMUNAS_POR_REGION[region]
        if comuna not in comunas_validas:
            self.add_error('comuna', f'La comuna "{comuna}" no pertenece a la región {region}.')
            return cleaned_data

        qs_duplicado = Ubicacion.objects.filter(
            region__iexact=region.strip(),
            comuna__iexact=comuna.strip()
        )
        if self.instance and self.instance.pk:
            qs_duplicado = qs_duplicado.exclude(pk=self.instance.pk)

        if qs_duplicado.exists():
            self.add_error(
                'comuna',
                f'La ubicación "{comuna}, {region}" ya se encuentra registrada en el directorio.'
            )

        return cleaned_data


UbicacionForm = FormUbicacion


class FormCatastrofe(forms.ModelForm):
    """ModelForm para la creación y edición de eventos catastróficos."""
    class Meta:
        model = Catastrofe
        fields = [
            'titulo',
            'tipo',
            'ubicacion',
            'ubicacion_territorial',
            'descripcion',
            'imagen_url',
            'fecha_ocurrencia',
            'activa',
        ]
        widgets = {
            'titulo': forms.TextInput(attrs={
                'class': 'input',
                'placeholder': 'Ej: Incendio Forestal Sector Reserva Peñuelas'
            }),
            'tipo': forms.Select(attrs={'class': 'input'}),
            'ubicacion': forms.TextInput(attrs={
                'class': 'input',
                'placeholder': 'Ej: Valparaíso, Región de Valparaíso'
            }),
            'ubicacion_territorial': forms.Select(attrs={'class': 'input'}),
            'descripcion': forms.Textarea(attrs={
                'class': 'input',
                'rows': 4,
                'style': 'height: auto; padding: 10px 14px;',
                'placeholder': 'Describa la situación de emergencia, sectores afectados y requerimientos urgentes...'
            }),
            'imagen_url': forms.URLInput(attrs={
                'class': 'input',
                'placeholder': 'https://images.unsplash.com/...'
            }),
            'fecha_ocurrencia': forms.DateInput(attrs={
                'class': 'input',
                'type': 'date'
            }),
            'activa': forms.CheckboxInput(attrs={
                'style': 'width: 18px; height: 18px;'
            }),
        }

    def clean_titulo(self):
        titulo = (self.cleaned_data.get('titulo') or '').strip()
        if len(titulo) < 5:
            raise forms.ValidationError('El título de la emergencia debe contener al menos 5 caracteres.')
        return titulo

    def clean_descripcion(self):
        descripcion = (self.cleaned_data.get('descripcion') or '').strip()
        if len(descripcion) < 15:
            raise forms.ValidationError('La descripción debe detallar la emergencia con al menos 15 caracteres.')
        return descripcion


class FormDonacion(forms.ModelForm):
    """ModelForm para validar y registrar donaciones ciudadanas."""
    class Meta:
        model = Donacion
        fields = ['nombre_donante', 'correo_donante', 'tipo', 'monto_estimado', 'detalle_o_monto']

    def clean_nombre_donante(self):
        nombre = (self.cleaned_data.get('nombre_donante') or '').strip()
        if len(nombre) < 3:
            raise forms.ValidationError('El nombre del donante o entidad debe tener al menos 3 caracteres.')
        return nombre

    def clean_detalle_o_monto(self):
        detalle = (self.cleaned_data.get('detalle_o_monto') or '').strip()
        if len(detalle) < 3:
            raise forms.ValidationError('Debe especificar el detalle o monto del aporte.')
        return detalle

    def clean_monto_estimado(self):
        monto = self.cleaned_data.get('monto_estimado')
        if monto is None:
            return Decimal('0.00')
        if monto < 0:
            raise forms.ValidationError('El monto estimado no puede ser negativo.')
        return monto


class FormCentroAcopio(forms.ModelForm):
    """ModelForm para la gestión de Centros de Acopio vinculados a Ubicaciones."""
    class Meta:
        model = CentroAcopio
        fields = ['nombre', 'ubicacion', 'coordinador', 'direccion', 'capacidad_maxima_m3', 'estado']
        widgets = {
            'nombre': forms.TextInput(attrs={'class': 'input'}),
            'ubicacion': forms.Select(attrs={'class': 'input'}),
            'coordinador': forms.Select(attrs={'class': 'input'}),
            'direccion': forms.TextInput(attrs={'class': 'input'}),
            'capacidad_maxima_m3': forms.NumberInput(attrs={'class': 'input', 'step': '0.01', 'min': '1'}),
            'estado': forms.Select(attrs={'class': 'input'}),
        }
