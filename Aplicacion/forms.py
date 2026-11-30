import re
import unicodedata
from decimal import Decimal

from django import forms
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.validators import RegexValidator

from .models import (
    Catastrofe,
    Donacion,
    Perfil,
    Ubicacion,
    Usuario,
    normalizar_telefono_chileno,
    validador_nombre_espanol,
    validador_password_ascii,
    validador_rut,
    validador_telefono,
)

PATRON_TELEFONO_CHILENO = re.compile(r'^(?:\+?56 *)?[2-9](?: *[0-9]){8}$')
PATRON_NOMBRE_ESPANOL = re.compile(r'^[A-Za-zÁÉÍÓÚáéíóúÑñÜü]+(?: [A-Za-zÁÉÍÓÚáéíóúÑñÜü]+)*$')
PATRON_PASSWORD_ASCII = re.compile(r'^[A-Za-z0-9@$!%*?&._\-#^+=~/:;,<>(){}\[\]|\\\'\"`]+$')
PATRON_USERNAME_SEGURO = re.compile(r'^[A-Za-z0-9._\-]+$')

CARACTERES_INVISIBLES_PROHIBIDOS = {
    '\u200b',
    '\u200c',
    '\u200d',
    '\u200e',
    '\u200f',
    '\u2060',
    '\ufeff',
    '\xa0',
    '\u202a', '\u202b', '\u202c', '\u202d', '\u202e',
}

validador_username_ascii = RegexValidator(
    regex=r'^[A-Za-z0-9._\-]+$',
    message='El nombre de usuario solo puede contener letras ASCII (sin tildes), números, puntos, guiones y guiones bajos.'
)

def _contiene_caracteres_control_o_invisibles(texto):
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

def validar_nombre_espanol_estricto(valor, etiqueta='El nombre'):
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

def validar_y_normalizar_telefono_chileno(valor):
    if valor is None:
        return ''

    texto_crudo = str(valor)
    if _contiene_caracteres_control_o_invisibles(texto_crudo):
        raise forms.ValidationError(
            'El teléfono contiene caracteres de control o Unicode invisibles no permitidos.'
        )

    limpio = texto_crudo.strip(' ')
    if not limpio:
        return ''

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

def validar_password_ascii_y_complejidad(password, username='', nombres='', apellidos='', email=''):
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

    usuario_eval = User(
        username=username or '',
        first_name=nombres or '',
        last_name=apellidos or '',
        email=email or '',
    )
    try:
        validate_password(texto_pwd, user=usuario_eval)
    except forms.ValidationError as exc:
        raise forms.ValidationError(list(exc.messages))

    return texto_pwd

def _validar_rut_chileno(rut_str):
    limpio = re.sub(r'[.\-\s]+', '', str(rut_str or '')).upper()
    if len(limpio) < 2 or not re.fullmatch(r'^[0-9]{7,8}[0-9K]$', limpio):
        raise forms.ValidationError(
            'El RUT ingresado no es válido (dígito verificador incorrecto).'
        )

    cuerpo, dv_ingresado = limpio[:-1], limpio[-1]
    suma = 0
    multiplicador = 2
    for digito in reversed(cuerpo):
        suma += int(digito) * multiplicador
        multiplicador = 2 if multiplicador == 7 else multiplicador + 1

    resto = 11 - (suma % 11)
    if resto == 11:
        dv_esperado = '0'
    elif resto == 10:
        dv_esperado = 'K'
    else:
        dv_esperado = str(resto)

    if dv_ingresado != dv_esperado:
        raise forms.ValidationError(
            'El RUT ingresado no es válido (dígito verificador incorrecto).'
        )

    return f'{cuerpo}-{dv_esperado}'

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
    'Arica y Parinacota': [
        'Arica', 'Camarones', 'General Lagos', 'Putre'
    ],
    'Tarapacá': [
        'Alto Hospicio', 'Camiña', 'Colchane', 'Huara', 'Iquique', 'Pica', 'Pozo Almonte'
    ],
    'Antofagasta': [
        'Antofagasta', 'Calama', 'María Elena', 'Mejillones', 'Ollagüe', 'San Pedro de Atacama', 'Sierra Gorda', 'Taltal', 'Tocopilla'
    ],
    'Atacama': [
        'Alto del Carmen', 'Caldera', 'Chañaral', 'Copiapó', 'Diego de Almagro', 'Freirina', 'Huasco', 'Tierra Amarilla', 'Vallenar'
    ],
    'Coquimbo': [
        'Andacollo', 'Canela', 'Combarbalá', 'Coquimbo', 'Illapel', 'La Higuera', 'La Serena', 'Los Vilos', 'Monte Patria', 'Ovalle', 'Paihuano', 'Punitaqui', 'Río Hurtado', 'Salamanca', 'Vicuña'
    ],
    'Valparaíso': [
        'Algarrobo', 'Cabildo', 'Calera', 'Calle Larga', 'Cartagena', 'Casablanca', 'Catemu', 'Concón', 'El Quisco', 'El Tabo', 'Hijuelas', 'Isla de Pascua', 'Juan Fernández', 'La Cruz', 'La Ligua', 'Limache', 'Llay-Llay', 'Los Andes', 'Nogales', 'Olmué', 'Panquehue', 'Papudo', 'Petorca', 'Puchuncaví', 'Putaendo', 'Quillota', 'Quilpué', 'Quintero', 'Rinconada', 'San Antonio', 'San Esteban', 'San Felipe', 'Santa María', 'Santo Domingo', 'Valparaíso', 'Villa Alemana', 'Viña del Mar', 'Zapallar'
    ],
    'Metropolitana de Santiago': [
        'Alhué', 'Buin', 'Calera de Tango', 'Cerrillos', 'Cerro Navia', 'Colina', 'Conchalí', 'Curacaví', 'El Bosque', 'El Monte', 'Estación Central', 'Huechuraba', 'Independencia', 'Isla de Maipo', 'La Cisterna', 'La Florida', 'La Granja', 'La Pintana', 'La Reina', 'Lampa', 'Las Condes', 'Lo Barnechea', 'Lo Espejo', 'Lo Prado', 'Macul', 'Maipú', 'María Pinto', 'Melipilla', 'Ñuñoa', 'Padre Hurtado', 'Paine', 'Pedro Aguirre Cerda', 'Peñaflor', 'Peñalolén', 'Pirque', 'Providencia', 'Pudahuel', 'Puente Alto', 'Quilicura', 'Quinta Normal', 'Recoleta', 'Renca', 'San Bernardo', 'San Joaquín', 'San José de Maipo', 'San Miguel', 'San Pedro', 'San Ramón', 'Santiago', 'Talagante', 'Tiltil', 'Vitacura'
    ],
    'Libertador General Bernardo O\'Higgins': [
        'Chépica', 'Chimbarongo', 'Codegua', 'Coinco', 'Coltauco', 'Doñihue', 'Graneros', 'La Estrella', 'Las Cabras', 'Litueche', 'Lolol', 'Machalí', 'Malloa', 'Marchihue', 'Mostazal', 'Nancagua', 'Navidad', 'Olivar', 'Palmilla', 'Paredones', 'Peralillo', 'Peumo', 'Pichidegua', 'Pichilemu', 'Placilla', 'Pumanque', 'Quinta de Tilcoco', 'Rancagua', 'Rengo', 'Requínoa', 'San Fernando', 'San Vicente', 'Santa Cruz'
    ],
    'Maule': [
        'Cauquenes', 'Chanco', 'Colbún', 'Constitución', 'Curepto', 'Curicó', 'Empedrado', 'Hualañé', 'Licantén', 'Linares', 'Longaví', 'Maule', 'Molina', 'Parral', 'Pelarco', 'Pelluhue', 'Pencahue', 'Rauco', 'Retiro', 'Río Claro', 'Romeral', 'Sagrada Familia', 'San Clemente', 'San Javier', 'San Rafael', 'Talca', 'Teno', 'Vichuquén', 'Villa Alegre', 'Yerbas Buenas'
    ],
    'Ñuble': [
        'Bulnes', 'Chillán', 'Chillán Viejo', 'Cobquecura', 'Coelemu', 'Coihueco', 'El Carmen', 'Ninhue', 'Ñiquén', 'Pemuco', 'Pinto', 'Portezuelo', 'Quillón', 'Quirihue', 'Ránquil', 'San Carlos', 'San Fabián', 'San Ignacio', 'San Nicolás', 'Treguaco', 'Yungay'
    ],
    'Biobío': [
        'Alto Biobío', 'Antuco', 'Arauco', 'Cabrero', 'Cañete', 'Chiguayante', 'Concepción', 'Contulmo', 'Coronel', 'Curanilahue', 'Florida', 'Hualpén', 'Hualqui', 'Laja', 'Lebu', 'Los Álamos', 'Los Ángeles', 'Lota', 'Mulchén', 'Nacimiento', 'Negrete', 'Penco', 'Quilaco', 'Quilleco', 'San Pedro de la Paz', 'San Rosendo', 'Santa Bárbara', 'Santa Juana', 'Talcahuano', 'Tirúa', 'Tomé', 'Tucapel', 'Yumbel'
    ],
    'La Araucanía': [
        'Angol', 'Carahue', 'Cholchol', 'Collipulli', 'Cunco', 'Curacautín', 'Curarrehue', 'Ercilla', 'Freire', 'Galvarino', 'Gorbea', 'Lautaro', 'Loncoche', 'Lonquimay', 'Los Sauces', 'Lumaco', 'Melipeuco', 'Nueva Imperial', 'Padre Las Casas', 'Perquenco', 'Pitrufquén', 'Pucón', 'Purén', 'Renaico', 'Saavedra', 'Temuco', 'Teodoro Schmidt', 'Toltén', 'Traiguén', 'Victoria', 'Vilcún', 'Villarrica'
    ],
    'Los Ríos': [
        'Corral', 'Futrono', 'La Unión', 'Lago Ranco', 'Lanco', 'Los Lagos', 'Máfil', 'Mariquina', 'Paillaco', 'Panguipulli', 'Río Bueno', 'Valdivia'
    ],
    'Los Lagos': [
        'Ancud', 'Calbuco', 'Castro', 'Chaitén', 'Chonchi', 'Cochamó', 'Curaco de Vélez', 'Dalcahue', 'Fresia', 'Frutillar', 'Futaleufú', 'Hualaihué', 'Llanquihue', 'Los Muermos', 'Maullín', 'Osorno', 'Palena', 'Puerto Montt', 'Puerto Octay', 'Puerto Varas', 'Puqueldón', 'Purranque', 'Puyehue', 'Queilén', 'Quellón', 'Quemchi', 'Quinchao', 'Río Negro', 'San Juan de la Costa', 'San Pablo'
    ],
    'Aysén del General Carlos Ibáñez del Campo': [
        'Aysén', 'Chile Chico', 'Cisnes', 'Cochrane', 'Coyhaique', 'Guaitecas', 'Lago Verde', 'O\'Higgins', 'Río Ibáñez', 'Tortel'
    ],
    'Magallanes y de la Antártica Chilena': [
        'Antártica', 'Cabo de Hornos', 'Laguna Blanca', 'Natales', 'Porvenir', 'Primavera', 'Punta Arenas', 'Río Verde', 'San Gregorio', 'Timaukel', 'Torres del Paine'
    ]
}

def normalizar_region(valor):
    if not valor:
        return valor
    for clave, _ in REGIONES_CHILE:
        if valor == clave:
            return clave
    limpio = valor.replace('Región de ', '').replace('Región del ', '').replace('Región ', '').strip()
    for clave, _ in REGIONES_CHILE:
        if clave and (clave in valor or limpio in clave or clave in limpio):
            return clave
    return valor

class FormularioLoginSeguro(forms.Form):
    username = forms.CharField(
        label='Nombre de usuario',
        max_length=150,
        strip=False,
        widget=forms.TextInput(attrs={
            'id': 'id_username',
            'placeholder': 'Ingresa tu usuario...',
            'autocomplete': 'username',
            'autofocus': True,
        })
    )
    password = forms.CharField(
        label='Contraseña',
        max_length=128,
        strip=False,
        widget=forms.PasswordInput(attrs={
            'id': 'id_password',
            'placeholder': '••••••••',
            'autocomplete': 'current-password',
        })
    )

    def clean_username(self):
        username = self.cleaned_data.get('username', '')
        if (
            not username
            or _contiene_caracteres_control_o_invisibles(username)
            or '--' in username
            or '/*' in username
            or any(c in username for c in ("'", '"', ';'))
            or not PATRON_USERNAME_SEGURO.fullmatch(username)
        ):
            raise forms.ValidationError('Formato de usuario inválido.')
        return username

    def clean_password(self):
        password = self.cleaned_data.get('password', '')
        if not password:
            raise forms.ValidationError('Debe ingresar una contraseña.')
        if '\x00' in password or _contiene_caracteres_control_o_invisibles(password):
            raise forms.ValidationError(
                'La contraseña contiene caracteres nulos o de control no permitidos.'
            )
        return password

class BaseFormularioCuenta(forms.Form):
    username = forms.CharField(
        label='Nombre de usuario',
        max_length=150,
        strip=False,
        validators=[validador_username_ascii],
        widget=forms.TextInput(attrs={
            'placeholder': 'Ej: marcela_solidaria',
            'autocomplete': 'username',
        })
    )
    nombres = forms.CharField(
        label='Nombres',
        max_length=100,
        strip=False,
        validators=[validador_nombre_espanol],
        widget=forms.TextInput(attrs={'placeholder': 'Ej: Marcela Andrea'})
    )
    apellidos = forms.CharField(
        label='Apellidos',
        max_length=100,
        strip=False,
        validators=[validador_nombre_espanol],
        widget=forms.TextInput(attrs={'placeholder': 'Ej: Soto Valdés'})
    )
    email = forms.EmailField(
        label='Correo electrónico',
        max_length=150,
        widget=forms.EmailInput(attrs={'placeholder': 'marcela@ejemplo.cl'})
    )
    telefono = forms.CharField(
        label='Teléfono de contacto',
        max_length=20,
        required=False,
        strip=False,
        validators=[validador_telefono],
        widget=forms.TextInput(attrs={'placeholder': '+56 9 8765 4321'})
    )
    password = forms.CharField(
        label='Contraseña',
        min_length=8,
        strip=False,
        validators=[validador_password_ascii],
        widget=forms.PasswordInput(attrs={'placeholder': 'Mínimo 8 caracteres (letras, números y símbolos)', 'autocomplete': 'new-password'})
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
        return validar_nombre_espanol_estricto(self.cleaned_data.get('nombres'), etiqueta='El campo Nombres')

    def clean_apellidos(self):
        return validar_nombre_espanol_estricto(self.cleaned_data.get('apellidos'), etiqueta='El campo Apellidos')

    def clean_email(self):
        return self.cleaned_data['email'].strip().lower()

    def clean_telefono(self):
        return validar_y_normalizar_telefono_chileno(self.cleaned_data.get('telefono'))

    def clean_password(self):
        password = self.cleaned_data.get('password', '')
        return validar_password_ascii_y_complejidad(
            password,
            username=self.data.get('username', ''),
            nombres=self.data.get('nombres', ''),
            apellidos=self.data.get('apellidos', ''),
            email=self.data.get('email', ''),
        )

class FormularioRegistroDonante(BaseFormularioCuenta):
    rut = forms.CharField(
        label='RUT',
        max_length=20,
        required=False,
        validators=[validador_rut],
        widget=forms.TextInput(attrs={'placeholder': '18.234.567-8'})
    )
    password_confirm = forms.CharField(
        label='Confirmar contraseña',
        min_length=8,
        strip=False,
        validators=[validador_password_ascii],
        widget=forms.PasswordInput(attrs={'placeholder': 'Repite tu contraseña', 'autocomplete': 'new-password'})
    )

    field_order = [
        'username',
        'nombres',
        'apellidos',
        'email',
        'rut',
        'telefono',
        'password',
        'password_confirm',
    ]

    def clean_username(self):
        username = super().clean_username()
        if User.objects.filter(username__iexact=username).exists() or Usuario.objects.filter(username__iexact=username).exists():
            raise forms.ValidationError('Este nombre de usuario ya está registrado.')
        return username

    def clean_email(self):
        email = super().clean_email()
        if User.objects.filter(email__iexact=email).exists() or Usuario.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError('Este correo electrónico ya se encuentra asociado a una cuenta.')
        return email

    def clean_rut(self):
        rut = (self.cleaned_data.get('rut') or '').strip()
        if not rut:
            return ''
        return _validar_rut_chileno(rut)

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

class FormularioUsuarioPrivilegiado(BaseFormularioCuenta):
    rol = forms.ChoiceField(
        label='Rol del Sistema a Asignar',
        choices=Perfil.ROL_PERFIL_CHOICES,
        widget=forms.Select(attrs={'class': 'input'})
    )
    organizacion = forms.CharField(
        label='Organización / Flota / Entidad',
        max_length=150,
        required=False,
        widget=forms.TextInput(attrs={'class': 'input', 'placeholder': 'Ej: Logística Austral / Centro Municipal'})
    )

    field_order = [
        'username',
        'nombres',
        'apellidos',
        'email',
        'telefono',
        'rol',
        'organizacion',
        'password',
    ]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        placeholders_admin = {
            'username': 'Ej: transportista_sur',
            'nombres': 'Ej: Camila Paz',
            'apellidos': 'Ej: Muñoz Vera',
            'email': 'usuario@handred.cl',
            'telefono': '+56 9 1204 2510',
            'password': 'Contraseña segura (mín. 8 caracteres)',
        }
        self.fields['password'].label = 'Contraseña Inicial'
        for nombre_campo, campo in self.fields.items():
            campo.widget.attrs['class'] = 'input'
            if nombre_campo in placeholders_admin:
                campo.widget.attrs['placeholder'] = placeholders_admin[nombre_campo]

class FormUbicacion(forms.ModelForm):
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
        region_actual = None

        if self.data and self.data.get('region'):
            region_actual = self.data.get('region')
        elif self.instance and self.instance.pk and self.instance.region:
            region_actual = normalizar_region(self.instance.region)
            self.initial['region'] = region_actual
            self.initial['comuna'] = self.instance.comuna

        if region_actual and region_actual in COMUNAS_POR_REGION:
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

class FormCatastrofe(forms.ModelForm):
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
            'fecha_ocurrencia': forms.DateInput(
                format='%Y-%m-%d',
                attrs={
                    'class': 'input',
                    'type': 'date',
                }
            ),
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

class DonacionForm(forms.ModelForm):
    class Meta:
        model = Donacion
        fields = ['nombre_donante', 'correo_donante', 'tipo', 'monto_estimado', 'detalle_o_monto']
        widgets = {
            'nombre_donante': forms.TextInput(attrs={
                'class': 'input',
                'placeholder': 'Ej: Marcela Soto',
            }),
            'correo_donante': forms.EmailInput(attrs={
                'class': 'input',
                'placeholder': 'marcela@ejemplo.com',
            }),
            'tipo': forms.Select(attrs={
                'class': 'input',
            }),
            'monto_estimado': forms.NumberInput(attrs={
                'class': 'input',
                'min': '1',
                'step': '100',
                'placeholder': 'Ej: 25000',
            }),
            'detalle_o_monto': forms.TextInput(attrs={
                'class': 'input',
                'placeholder': 'Ej: 5 cajas de leche y 2 frazadas o $25.000',
            }),
        }
        error_messages = {
            'nombre_donante': {
                'required': 'Debe indicar el nombre del donante o entidad.',
            },
            'correo_donante': {
                'required': 'Debe ingresar un correo electrónico de contacto.',
                'invalid': 'Ingrese un correo electrónico válido.',
            },
            'tipo': {
                'required': 'Debe seleccionar una categoría de aporte válida.',
                'invalid_choice': 'La categoría de aporte seleccionada no es válida.',
            },
            'monto_estimado': {
                'required': 'Debe ingresar un monto o valor estimado mayor a cero.',
                'invalid': 'Ingrese un monto o cantidad numérica válida.',
            },
            'detalle_o_monto': {
                'required': 'Debe describir el detalle de su aporte.',
            },
        }

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['tipo'].choices = [('', 'Seleccionar Tipo')] + list(Donacion.TIPO_DONACION)
        self.fields['monto_estimado'].required = True

    def clean_nombre_donante(self):
        raw_nombre = self.cleaned_data.get('nombre_donante') or ''
        if _contiene_caracteres_control_o_invisibles(raw_nombre):
            raise forms.ValidationError('El nombre contiene caracteres de control o invisibles no permitidos.')
        nombre = raw_nombre.strip()
        if len(nombre) < 3:
            raise forms.ValidationError('El nombre del donante o entidad debe tener al menos 3 caracteres.')
        return nombre

    def clean_correo_donante(self):
        correo = (self.cleaned_data.get('correo_donante') or '').strip().lower()
        if not correo:
            raise forms.ValidationError('Debe ingresar un correo electrónico válido.')
        return correo

    def clean_tipo(self):
        tipo = (self.cleaned_data.get('tipo') or '').strip()
        if tipo not in dict(Donacion.TIPO_DONACION):
            raise forms.ValidationError('Seleccione una categoría de donación válida.')
        return tipo

    def clean_monto_estimado(self):
        monto = self.cleaned_data.get('monto_estimado')
        if monto is None or monto <= Decimal('0'):
            raise forms.ValidationError('El monto o valor estimado debe ser estrictamente mayor a cero.')
        return monto

    def clean_detalle_o_monto(self):
        raw_detalle = self.cleaned_data.get('detalle_o_monto') or ''
        if _contiene_caracteres_control_o_invisibles(raw_detalle):
            raise forms.ValidationError('El detalle del aporte contiene caracteres de control no permitidos.')
        detalle = raw_detalle.strip()
        if len(detalle) < 5:
            raise forms.ValidationError('El detalle del aporte debe tener al menos 5 caracteres descriptivos.')
        return detalle

    def clean(self):
        cleaned_data = super().clean()
        tipo = cleaned_data.get('tipo')
        monto = cleaned_data.get('monto_estimado')
        detalle = cleaned_data.get('detalle_o_monto')

        if tipo and tipo not in dict(Donacion.TIPO_DONACION):
            self.add_error('tipo', 'La categoría seleccionada no pertenece a las opciones válidas.')
        if monto is not None and monto <= Decimal('0'):
            self.add_error('monto_estimado', 'El monto o valor estimado debe ser mayor a cero.')
        if detalle is not None and not detalle.strip():
            self.add_error('detalle_o_monto', 'El detalle del aporte no puede estar vacío.')

        return cleaned_data

FormDonacion = DonacionForm
