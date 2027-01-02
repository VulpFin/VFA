/* Copyright (C) 2025 TG11  -  AGPL-3.0-or-later (see LICENSE)
 *
 * _vulp - thin CPython wrapper around vulp.c (the codec itself has no Python dependency).
 * Errors become ValueError with the vulp error text; vfa2.py turns them into VFAError.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include "vulp.h"

#define MAX_IN ((Py_ssize_t)1 << 31)

static PyObject *err(int rc) { PyErr_SetString(PyExc_ValueError, vulp_strerror(rc)); return NULL; }

static PyObject *py_tans_encode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    PyObject *res;
    size_t cap, out_len = 0;
    int rc;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*", &in)) return NULL;
    if (in.len > MAX_IN) { PyBuffer_Release(&in); PyErr_SetString(PyExc_ValueError, "input too large"); return NULL; }
    cap = vulp_tans_bound((size_t)in.len);
    res = PyBytes_FromStringAndSize(NULL, (Py_ssize_t)cap);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_tans_encode((const uint8_t *)in.buf, (size_t)in.len, (uint8_t *)PyBytes_AS_STRING(res), cap, &out_len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    if (_PyBytes_Resize(&res, (Py_ssize_t)out_len) < 0) return NULL;
    return res;
}

static PyObject *py_tans_decode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    Py_ssize_t n;
    PyObject *res;
    int rc;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*n", &in, &n)) return NULL;
    if (n < 0 || n > MAX_IN) { PyBuffer_Release(&in); PyErr_SetString(PyExc_ValueError, "bad output size"); return NULL; }
    res = PyBytes_FromStringAndSize(NULL, n);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_tans_decode((const uint8_t *)in.buf, (size_t)in.len, (uint8_t *)PyBytes_AS_STRING(res), (size_t)n);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    return res;
}

static PyObject *filter_common(PyObject *args, int inverse)
{
    int fid, rc;
    Py_buffer p, in;
    PyObject *res;
    if (!PyArg_ParseTuple(args, "iy*y*", &fid, &p, &in)) return NULL;
    res = PyBytes_FromStringAndSize(NULL, in.len);
    if (!res) { PyBuffer_Release(&p); PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = (inverse ? vulp_filter_inv : vulp_filter_fwd)(fid, (const uint8_t *)p.buf, (size_t)p.len,
                                                       (const uint8_t *)in.buf, (uint8_t *)PyBytes_AS_STRING(res), (size_t)in.len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&p); PyBuffer_Release(&in);
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    return res;
}

static PyObject *py_filter_fwd(PyObject *self, PyObject *args) { (void)self; return filter_common(args, 0); }
static PyObject *py_filter_inv(PyObject *self, PyObject *args) { (void)self; return filter_common(args, 1); }

static PyObject *py_cost(PyObject *self, PyObject *args)
{
    Py_buffer in;
    uint64_t c;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*", &in)) return NULL;
    Py_BEGIN_ALLOW_THREADS
    c = vulp_cost_order0((const uint8_t *)in.buf, (size_t)in.len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    return PyLong_FromUnsignedLongLong(c);
}

static PyObject *py_lz_encode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    int level = 6, rc;
    PyObject *res;
    size_t cap, out_len = 0;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*|i", &in, &level)) return NULL;
    if (in.len > MAX_IN) { PyBuffer_Release(&in); PyErr_SetString(PyExc_ValueError, "input too large"); return NULL; }
    /* only output smaller than the input is useful (the writer stores the chunk otherwise): no 2x worst-case buffer */
    cap = (size_t)in.len + 4096;
    res = PyBytes_FromStringAndSize(NULL, (Py_ssize_t)cap);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_lz_encode((const uint8_t *)in.buf, (size_t)in.len, level, (uint8_t *)PyBytes_AS_STRING(res), cap, &out_len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc == VULP_E_SPACE) { Py_DECREF(res); Py_RETURN_NONE; }          /* does not fit: LZ does not pay off */
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    if (_PyBytes_Resize(&res, (Py_ssize_t)out_len) < 0) return NULL;
    return res;
}

static PyObject *py_lz_decode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    Py_ssize_t n;
    PyObject *res;
    int rc;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*n", &in, &n)) return NULL;
    if (n < 0 || n > MAX_IN) { PyBuffer_Release(&in); PyErr_SetString(PyExc_ValueError, "bad output size"); return NULL; }
    res = PyBytes_FromStringAndSize(NULL, n);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_lz_decode((const uint8_t *)in.buf, (size_t)in.len, (uint8_t *)PyBytes_AS_STRING(res), (size_t)n);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    return res;
}

static PyObject *py_cm_encode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    int tbits = 22, rc;
    PyObject *res;
    size_t cap, out_len = 0;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*|i", &in, &tbits)) return NULL;
    if (in.len > MAX_IN) { PyBuffer_Release(&in); PyErr_SetString(PyExc_ValueError, "input too large"); return NULL; }
    cap = (size_t)in.len + 4096;                     /* only output smaller than the input is useful */
    res = PyBytes_FromStringAndSize(NULL, (Py_ssize_t)cap);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_cm_encode((const uint8_t *)in.buf, (size_t)in.len, tbits, (uint8_t *)PyBytes_AS_STRING(res), cap, &out_len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc == VULP_E_SPACE) { Py_DECREF(res); Py_RETURN_NONE; }
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    if (_PyBytes_Resize(&res, (Py_ssize_t)out_len) < 0) return NULL;
    return res;
}

static PyObject *py_cm_decode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    Py_ssize_t n;
    int tbits, rc;
    PyObject *res;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*ni", &in, &n, &tbits)) return NULL;
    if (n < 0 || n > MAX_IN) { PyBuffer_Release(&in); PyErr_SetString(PyExc_ValueError, "bad output size"); return NULL; }
    res = PyBytes_FromStringAndSize(NULL, n);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_cm_decode((const uint8_t *)in.buf, (size_t)in.len, tbits, (uint8_t *)PyBytes_AS_STRING(res), (size_t)n);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    return res;
}

static PyObject *py_stl_probe(PyObject *self, PyObject *args)
{
    Py_buffer in;
    int dec;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*", &in)) return NULL;
    Py_BEGIN_ALLOW_THREADS
    dec = vulp_stl_probe((const uint8_t *)in.buf, (size_t)in.len / 50);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    return PyLong_FromLong(dec);
}

static PyObject *py_stl_encode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    Py_ssize_t prefix, nt;
    int dec, rc;
    PyObject *res;
    size_t cap, out_len = 0;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*inn", &in, &dec, &prefix, &nt)) return NULL;
    if (in.len > MAX_IN || prefix < 0 || nt < 0) { PyBuffer_Release(&in); return err(VULP_E_PARAM); }
    cap = (size_t)in.len + 4096;                     /* only output smaller than the input is useful */
    res = PyBytes_FromStringAndSize(NULL, (Py_ssize_t)cap);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_stl_encode((const uint8_t *)in.buf, (size_t)in.len, dec, (size_t)prefix, (size_t)nt,
                         (uint8_t *)PyBytes_AS_STRING(res), cap, &out_len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc == VULP_E_SPACE) { Py_DECREF(res); Py_RETURN_NONE; }
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    if (_PyBytes_Resize(&res, (Py_ssize_t)out_len) < 0) return NULL;
    return res;
}

static PyObject *py_stl_decode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    Py_ssize_t n, prefix, nt;
    int dec, rc;
    PyObject *res;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*ninn", &in, &n, &dec, &prefix, &nt)) return NULL;
    if (n < 0 || n > MAX_IN || prefix < 0 || nt < 0) { PyBuffer_Release(&in); return err(VULP_E_PARAM); }
    res = PyBytes_FromStringAndSize(NULL, n);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_stl_decode((const uint8_t *)in.buf, (size_t)in.len, dec, (size_t)prefix, (size_t)nt,
                         (uint8_t *)PyBytes_AS_STRING(res), (size_t)n);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    return res;
}

static PyObject *py_obj_encode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    int rc, syntax = 0;
    PyObject *res;
    size_t cap, out_len = 0;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*|i", &in, &syntax)) return NULL;
    if (in.len > MAX_IN) { PyBuffer_Release(&in); return err(VULP_E_PARAM); }
    cap = (size_t)in.len + 4096;                     /* only output smaller than the input is useful */
    res = PyBytes_FromStringAndSize(NULL, (Py_ssize_t)cap);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_obj_encode((const uint8_t *)in.buf, (size_t)in.len, syntax, (uint8_t *)PyBytes_AS_STRING(res), cap, &out_len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc == VULP_E_SPACE) { Py_DECREF(res); Py_RETURN_NONE; }
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    if (_PyBytes_Resize(&res, (Py_ssize_t)out_len) < 0) return NULL;
    return res;
}

static PyObject *py_obj_decode(PyObject *self, PyObject *args)
{
    Py_buffer in;
    Py_ssize_t n;
    int rc;
    PyObject *res;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*n", &in, &n)) return NULL;
    if (n < 0 || n > MAX_IN) { PyBuffer_Release(&in); return err(VULP_E_PARAM); }
    res = PyBytes_FromStringAndSize(NULL, n);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_obj_decode((const uint8_t *)in.buf, (size_t)in.len, (uint8_t *)PyBytes_AS_STRING(res), (size_t)n);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    return res;
}

static PyObject *py_mesh_encode(PyObject *self, PyObject *args)
{
    Py_buffer in, lay;
    int rc;
    PyObject *res, *rest;
    size_t cap, out_len = 0, rest_len = 0;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*", &in, &lay)) return NULL;
    if (in.len > MAX_IN) { PyBuffer_Release(&in); PyBuffer_Release(&lay); return err(VULP_E_PARAM); }
    cap = (size_t)in.len + 4096;                     /* only output smaller than the input is useful */
    res = PyBytes_FromStringAndSize(NULL, (Py_ssize_t)cap); rest = PyBytes_FromStringAndSize(NULL, in.len);
    if (!res || !rest) { Py_XDECREF(res); Py_XDECREF(rest); PyBuffer_Release(&in); PyBuffer_Release(&lay); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_mesh_encode((const uint8_t *)in.buf, (size_t)in.len, (const uint8_t *)lay.buf, (size_t)lay.len,
                          (uint8_t *)PyBytes_AS_STRING(res), cap, &out_len, (uint8_t *)PyBytes_AS_STRING(rest), &rest_len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in); PyBuffer_Release(&lay);
    if (rc != VULP_OK) { Py_DECREF(res); Py_DECREF(rest); if (rc == VULP_E_SPACE) Py_RETURN_NONE; return err(rc); }
    if (_PyBytes_Resize(&res, (Py_ssize_t)out_len) < 0) { Py_DECREF(rest); return NULL; }
    if (_PyBytes_Resize(&rest, (Py_ssize_t)rest_len) < 0) { Py_DECREF(res); return NULL; }
    return Py_BuildValue("(NN)", res, rest);
}

static PyObject *py_mesh_decode(PyObject *self, PyObject *args)
{
    Py_buffer in, lay, rest;
    Py_ssize_t n;
    int rc;
    PyObject *res;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*y*n", &in, &lay, &rest, &n)) return NULL;
    res = n < 0 || n > MAX_IN ? err(VULP_E_PARAM) : PyBytes_FromStringAndSize(NULL, n);
    if (res) {
        Py_BEGIN_ALLOW_THREADS
        rc = vulp_mesh_decode((const uint8_t *)in.buf, (size_t)in.len, (const uint8_t *)lay.buf, (size_t)lay.len,
                              (const uint8_t *)rest.buf, (size_t)rest.len, (uint8_t *)PyBytes_AS_STRING(res), (size_t)n);
        Py_END_ALLOW_THREADS
        if (rc != VULP_OK) { Py_DECREF(res); res = err(rc); }
    }
    PyBuffer_Release(&in); PyBuffer_Release(&lay); PyBuffer_Release(&rest);
    return res;
}

static PyObject *py_deflate(PyObject *self, PyObject *args)
{
    Py_buffer in;
    Py_ssize_t n;
    int method, rc;
    size_t out_len = 0;
    PyObject *res;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*in", &in, &method, &n)) return NULL;
    if (n < 0 || n > MAX_IN) { PyBuffer_Release(&in); return err(VULP_E_PARAM); }
    res = PyBytes_FromStringAndSize(NULL, n);
    if (!res) { PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_deflate((const uint8_t *)in.buf, (size_t)in.len, method, (uint8_t *)PyBytes_AS_STRING(res), (size_t)n, &out_len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    if (rc == VULP_E_SPACE || (rc == VULP_OK && out_len != (size_t)n)) rc = VULP_E_CORRUPT;
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    return res;
}

static PyObject *py_deflate_find(PyObject *self, PyObject *args)
{
    Py_buffer in, want;
    int rc;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*y*", &in, &want)) return NULL;
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_deflate_find((const uint8_t *)in.buf, (size_t)in.len, (const uint8_t *)want.buf, (size_t)want.len);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in); PyBuffer_Release(&want);
    if (rc < 0) return err(rc);
    return PyLong_FromLong(rc);
}

static PyObject *py_cdc(PyObject *self, PyObject *args)
{
    Py_buffer in;
    unsigned int min_size, avg_log, max_size;
    size_t maxc, nc, i;
    uint64_t *cuts;
    PyObject *res;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*III", &in, &min_size, &avg_log, &max_size)) return NULL;
    if (min_size == 0 || max_size < min_size) { PyBuffer_Release(&in); PyErr_SetString(PyExc_ValueError, "bad sizes"); return NULL; }
    maxc = (size_t)in.len / min_size + 2;
    cuts = (uint64_t *)PyMem_Malloc(maxc * sizeof(uint64_t));
    if (!cuts) { PyBuffer_Release(&in); return PyErr_NoMemory(); }
    Py_BEGIN_ALLOW_THREADS
    nc = vulp_cdc((const uint8_t *)in.buf, (size_t)in.len, min_size, avg_log, max_size, cuts, maxc);
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&in);
    res = PyList_New((Py_ssize_t)nc);
    if (res) for (i = 0; i < nc; i++) PyList_SET_ITEM(res, (Py_ssize_t)i, PyLong_FromUnsignedLongLong(cuts[i]));
    PyMem_Free(cuts);
    return res;
}

static PyObject *py_rs_apply(PyObject *self, PyObject *args)
{
    Py_buffer m, in;
    Py_ssize_t rows, size;
    PyObject *res;
    int rc;
    (void)self;
    if (!PyArg_ParseTuple(args, "y*ny*n", &m, &rows, &in, &size)) return NULL;
    if (rows < 1 || rows > 255 || size < 1 || size > MAX_IN / 255 || m.len < rows || m.len % rows
        || m.len / rows > 255 || in.len != m.len / rows * size) {
        PyBuffer_Release(&m); PyBuffer_Release(&in); return err(VULP_E_PARAM);
    }
    res = PyBytes_FromStringAndSize(NULL, rows * size);
    if (!res) { PyBuffer_Release(&m); PyBuffer_Release(&in); return NULL; }
    Py_BEGIN_ALLOW_THREADS
    rc = vulp_rs_apply((const uint8_t *)m.buf, (size_t)rows, (size_t)(m.len / rows), (const uint8_t *)in.buf, (size_t)size,
                       (uint8_t *)PyBytes_AS_STRING(res));
    Py_END_ALLOW_THREADS
    PyBuffer_Release(&m); PyBuffer_Release(&in);
    if (rc != VULP_OK) { Py_DECREF(res); return err(rc); }
    return res;
}

static PyMethodDef methods[] = {
    {"tans_encode", py_tans_encode, METH_VARARGS, "tans_encode(data) -> bytes"},
    {"tans_decode", py_tans_decode, METH_VARARGS, "tans_decode(payload, raw_size) -> bytes (ValueError if corrupt)"},
    {"filter_fwd", py_filter_fwd, METH_VARARGS, "filter_fwd(id, params, data) -> bytes"},
    {"filter_inv", py_filter_inv, METH_VARARGS, "filter_inv(id, params, data) -> bytes"},
    {"cost", py_cost, METH_VARARGS, "cost(data) -> estimated order-0 coded size in 1/65536 bits"},
    {"lz_encode", py_lz_encode, METH_VARARGS, "lz_encode(data, level=6) -> bytes, or None if it would not be smaller"},
    {"lz_decode", py_lz_decode, METH_VARARGS, "lz_decode(payload, raw_size) -> bytes (ValueError if corrupt)"},
    {"cm_encode", py_cm_encode, METH_VARARGS, "cm_encode(data, tbits=22) -> bytes, or None if it would not be smaller"},
    {"cm_decode", py_cm_decode, METH_VARARGS, "cm_decode(payload, raw_size, tbits) -> bytes (ValueError if corrupt)"},
    {"stl_probe", py_stl_probe, METH_VARARGS, "stl_probe(records) -> decimals that suit these 50-byte records, -1 if not triangles"},
    {"stl_encode", py_stl_encode, METH_VARARGS, "stl_encode(data, decimals, prefix, triangles) -> bytes, or None if it would not be smaller"},
    {"stl_decode", py_stl_decode, METH_VARARGS, "stl_decode(payload, raw_size, decimals, prefix, triangles) -> bytes (ValueError if corrupt)"},
    {"mesh_encode", py_mesh_encode, METH_VARARGS, "mesh_encode(data, layout) -> (bytes, bytes the layout does not name), or None if it does not fit"},
    {"mesh_decode", py_mesh_decode, METH_VARARGS, "mesh_decode(payload, layout, rest, raw_size) -> bytes (ValueError if corrupt)"},
    {"obj_encode", py_obj_encode, METH_VARARGS, "obj_encode(data, syntax=0) -> bytes, or None if it would not be smaller"},
    {"obj_decode", py_obj_decode, METH_VARARGS, "obj_decode(payload, raw_size) -> bytes (ValueError if corrupt)"},
    {"deflate", py_deflate, METH_VARARGS, "deflate(data, method, size) -> bytes (ValueError unless there are exactly size)"},
    {"deflate_find", py_deflate_find, METH_VARARGS, "deflate_find(data, wanted) -> the method that turns data into wanted, or 0"},
    {"cdc", py_cdc, METH_VARARGS, "cdc(data, min_size, avg_log, max_size) -> list of segment end offsets"},
    {"rs_apply", py_rs_apply, METH_VARARGS, "rs_apply(matrix, rows, data, block size) -> matrix x data over GF(2^8), as rows blocks"},
    {NULL, NULL, 0, NULL}
};

static struct PyModuleDef mod = { PyModuleDef_HEAD_INIT, "_vulp", "VFA2 codec core (vulp.c)", -1, methods, NULL, NULL, NULL, NULL };

PyMODINIT_FUNC PyInit__vulp(void)
{
    PyObject *m = PyModule_Create(&mod);
    if (m) PyModule_AddIntConstant(m, "VERSION", VULP_VERSION);
    return m;
}
