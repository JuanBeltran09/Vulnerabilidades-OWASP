# 🔥 FireProbe Lab — Vulnerabilidad de Manejo Inadecuado de Excepciones en Firebase

> **CWE-209** · Generation of Error Message Containing Sensitive Information  
> Laboratorio educativo de seguridad en aplicaciones web con Firestore.

---

## 📋 Introducción

El **manejo inadecuado de excepciones** ocurre cuando una aplicación expone al cliente información interna de los errores del backend: códigos de error específicos, rutas de colecciones, mensajes del SDK, stacktraces, etc.

En el contexto de **Firebase/Firestore**, esta vulnerabilidad permite a un atacante **diferenciar entre un documento que no existe y un documento que existe pero al que no tiene permiso de acceso**, simplemente observando el código de error devuelto (`not-found` vs `permission-denied`). Con este comportamiento es posible realizar **enumeración de recursos** (IDs válidos en la base de datos) sin necesidad de privilegios.

---

## ⚙️ Pasos de Configuración

### 1. Crear el proyecto Firebase

1. Ir a [console.firebase.google.com](https://console.firebase.google.com) y crear un nuevo proyecto.
2. En el menú lateral, ir a **Firestore Database → Crear base de datos**.
3. Empezar en **modo prueba** (luego aplicar reglas restrictivas).
4. Ir a **Configuración del proyecto → Aplicaciones web** y registrar una app para obtener las credenciales (`apiKey`, `authDomain`, `projectId`, `appId`).

### 2. Definir reglas de seguridad restrictivas

En **Firestore → Reglas**, pegar lo siguiente:

```
rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    match /perfiles/{perfilId} {
      // Solo el propietario del documento puede leerlo
      allow read: if request.auth != null
                  && request.auth.uid == resource.data.userId;
    }
    // Bloquear todo lo demás
    match /{document=**} {
      allow read, write: if false;
    }
  }
}
```

### 3. Insertar documentos de prueba

Puedes usar la consola de Firestore o el siguiente script Node.js:

```js
// seed.js — Ejecutar: node seed.js
const { initializeApp, cert } = require('firebase-admin/app');
const { getFirestore }        = require('firebase-admin/firestore');
const serviceAccount = require('./serviceAccountKey.json');

initializeApp({ credential: cert(serviceAccount) });
const db = getFirestore();

const perfiles = [
  {
    id: 'perfil_001',
    data: {
      nombre: 'Ana García',       rol: 'admin',
      email:  'ana@empresa.com',  plan: 'Enterprise',
      tarjetaCredito: '4111-1111-1111-1111',
      documento: '12345678A',     telefono: '+34 600 000 001',
      userId: 'UID_DE_ANA',       creado: '2024-01-15',
      ultimoAcceso: '2024-12-01'
    }
  },
  {
    id: 'perfil_002',
    data: {
      nombre: 'Luis Martínez',    rol: 'developer',
      email:  'luis@empresa.com', plan: 'Pro',
      tarjetaCredito: '5500-0000-0000-0004',
      documento: '87654321B',     telefono: '+34 600 000 002',
      userId: 'UID_DE_LUIS',      creado: '2024-03-20',
      ultimoAcceso: '2024-11-28'
    }
  },
  // Agrega más perfiles según sea necesario
];

(async () => {
  for (const p of perfiles) {
    await db.collection('perfiles').doc(p.id).set(p.data);
    console.log(`Insertado: ${p.id}`);
  }
  process.exit(0);
})();
```

> ⚠️ Los `userId` en los documentos deben ser diferentes al UID anónimo generado por la app para que las reglas denieguen el acceso.

---

## 🎨 Diseño de la Aplicación Web

La interfaz usa un **estilo terminal/cyberpunk oscuro** coherente con el tema de seguridad:

| Decisión de diseño | Justificación |
|---|---|
| Paleta oscura (`#0a0c10`) con acento cian (`#00e5ff`) | Refuerza el contexto de análisis técnico/seguridad |
| Tipografía `IBM Plex Mono` + `Syne` | Código legible + display con carácter |
| Grilla de scanlines + textura de ruido | Profundidad visual sin imágenes externas |
| `error-dump` resaltado en rojo | Visualiza claramente la información filtrada |
| Nota del atacante contextual | Enseña el impacto en tiempo real |
| Datos sensibles con blur (hover para revelar) | Muestra que hay datos sensibles sin exponerlos innecesariamente |
| Responsive, sin dependencias externas | Desplegable en Vercel tal cual |

La UX incluye spinners de carga, validación de campos vacíos, toasts de notificación y transiciones suaves entre estados.

---

## 🔍 Evidencia de la Vulnerabilidad

### Caso 1 — Documento existente, acceso denegado

**Acción:** Buscar `perfil_001` con un usuario anónimo (UID ≠ `UID_DE_ANA`).  
**Resultado esperado en pantalla:**

```json
{
  "code": "permission-denied",
  "message": "Missing or insufficient permissions.",
  "name": "FirebaseError",
  "customData": {},
  "stack": "FirebaseError: Missing or insufficient permissions.\n    at ..."
}
```

**Lo que revela:** El documento **SÍ EXISTE**, pero el usuario no tiene permiso.

---

### Caso 2 — Documento inexistente

**Acción:** Buscar `perfil_xyz_9999` (ID que no existe).  
**Resultado esperado en pantalla:**

```json
{
  "code": "firestore/not-found",
  "message": "No such document: /perfiles/perfil_xyz_9999",
  "path": "projects/mi-proyecto/databases/(default)/documents/perfiles/perfil_xyz_9999",
  "status": 404
}
```

**Lo que revela:** El ID **NO EXISTE** en la base de datos, y además se filtra la ruta interna del proyecto.

---

### Diferencia explotable

| Código de error | Significado para el atacante |
|---|---|
| `permission-denied` | El documento **existe** → ID válido ✅ |
| `not-found` / `firestore/not-found` | El documento **no existe** → ID inválido ❌ |

Un atacante puede iterar IDs automáticamente y construir un diccionario de IDs válidos.

---

## 💀 Impacto — ¿Qué puede hacer un atacante?

### Enumeración de IDs válidos (script de ejemplo conceptual)

```js
// ⚠️ Solo con fines educativos — NO usar en sistemas reales sin autorización
async function enumerar(listaIds) {
  const validos = [];
  for (const id of listaIds) {
    try {
      const snap = await getDoc(doc(db, 'perfiles', id));
      if (snap.exists()) validos.push({ id, estado: 'accesible' });
    } catch (err) {
      if (err.code === 'permission-denied') {
        // ← El documento EXISTE pero no tenemos acceso
        validos.push({ id, estado: 'existe_sin_acceso' });
      }
      // Si es not-found, simplemente descartamos
    }
  }
  return validos;
}
```

### Consecuencias

1. **Enumeración de recursos**: Conocer qué IDs existen en la colección `perfiles`.
2. **Deducción de estructura**: La ruta filtrada (`/databases/(default)/documents/perfiles/`) revela la estructura de colecciones.
3. **Escalada de ataque**: Con los IDs válidos, un atacante puede intentar escaladas de privilegio, IDOR u otros vectores.
4. **Reconocimiento pasivo**: Sin generar alertas evidentes (es una lectura fallida, no una escritura).

---

## 🛡️ Mitigación

### 1. Catch genérico en el cliente (corrección inmediata)

```js
// ✅ CORRECTO — Nunca exponer detalles del error al cliente
try {
  const docSnap = await getDoc(doc(db, 'perfiles', idPerfil));
  if (docSnap.exists()) {
    mostrarPerfil(docSnap.data());
  } else {
    mostrarMensajeGenerico('Recurso no disponible.');
  }
} catch (err) {
  // Loguear internamente (servicio de logging, no consola en producción)
  logger.error('Firestore error', { code: err.code, uid: auth.currentUser?.uid });

  // Al cliente: mensaje genérico sin detalles
  mostrarMensajeGenerico('Error al cargar los datos. Intenta nuevamente.');
}
```

### 2. Usar Cloud Functions como capa intermedia

En lugar de acceder a Firestore directamente desde el cliente, usar una **Cloud Function** que:
- Valide la identidad y permisos internamente.
- Devuelva solo la información necesaria (principio de mínimo privilegio).
- Nunca exponga códigos de error de Firestore al cliente.

```js
// Cloud Function (Node.js)
exports.getPerfil = functions.https.onCall(async (data, context) => {
  if (!context.auth) throw new functions.https.HttpsError('unauthenticated', 'No autenticado');

  const snap = await admin.firestore().doc(`perfiles/${data.id}`).get();

  if (!snap.exists || snap.data().userId !== context.auth.uid) {
    // Mismo mensaje para ambos casos → sin distinción posible
    throw new functions.https.HttpsError('not-found', 'Recurso no disponible');
  }

  return { nombre: snap.data().nombre, email: snap.data().email };
  // Solo devolver los campos necesarios
});
```

### 3. Reglas de Firestore más granulares

Asegurarse de que las reglas no permitan inferir la existencia de documentos a usuarios no autorizados. En algunos casos, considerar estructuras de colección que no sean predecibles por ID.

### 4. Monitoreo y rate limiting

- Activar **Firebase App Check** para verificar la legitimidad del cliente.
- Configurar alertas en **Cloud Monitoring** para patrones de lecturas masivas con errores `permission-denied`.
- Implementar rate limiting en Cloud Functions.

---

## 🚀 Despliegue en Vercel

La aplicación es un único archivo HTML sin dependencias de build. Para desplegarla:

```bash
# 1. Clonar/descargar el repo
# 2. Desde la raíz del proyecto:
npx vercel deploy --prod
```

O simplemente arrastrar la carpeta a [vercel.com/new](https://vercel.com/new) para despliegue instantáneo.

La app usa el SDK de Firebase desde CDN de Google (`gstatic.com`), por lo que no requiere instalación de dependencias.

---

## 📁 Estructura del Proyecto

```
fireprobe-lab/
├── index.html        ← Aplicación web vulnerable (cliente Firebase)
├── README.md         ← Esta documentación
└── seed.js           ← Script opcional para insertar datos de prueba
```

---

## ✅ Conclusión

Este laboratorio demuestra cómo un error aparentemente menor —no filtrar el mensaje de error antes de mostrarlo al usuario— puede convertirse en un vector de ataque real. La diferencia entre `permission-denied` y `not-found` parece trivial, pero le proporciona a un atacante información de **inteligencia sobre la estructura de datos** sin necesidad de privilegios especiales.

**La regla de oro:** el cliente nunca debe recibir más información de la estrictamente necesaria para ofrecer una buena experiencia de usuario. Los detalles técnicos de los errores pertenecen a los logs del servidor, nunca a la pantalla del usuario final.

---

*Laboratorio desarrollado con fines exclusivamente educativos. No usar en sistemas productivos sin autorización.*