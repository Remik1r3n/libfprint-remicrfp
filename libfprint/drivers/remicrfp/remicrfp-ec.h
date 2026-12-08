/*
 * remicrfp - Async ChromeOS EC transfer helpers
 *
 * Copyright (C) 2026 Remik1r3n <remik1r3n@outlook.com>
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA
 */

#pragma once

#include <glib.h>

#include "fpi-device.h"

G_BEGIN_DECLS

typedef struct _RemiCrfpEcTransfer
{
  FpDevice     *device;

  int           command;
  int           version;
  int           ec_result;
  void         *outdata;
  int           outsize;
  void         *indata;
  int           insize;
  int           inlen;

  unsigned long event_mask;
} RemiCrfpEcTransfer;

typedef void (*RemiCrfpEcTransferCallback) (RemiCrfpEcTransfer *transfer,
                                            GAsyncResult       *result,
                                            gpointer            user_data);

RemiCrfpEcTransfer *remicrfp_ec_transfer_new_cmd (FpDevice     *device,
                                                  int           command,
                                                  int           version,
                                                  gconstpointer outdata,
                                                  int           outsize,
                                                  int           insize);

RemiCrfpEcTransfer *remicrfp_ec_transfer_new_eventmask (FpDevice     *device,
                                                        unsigned long event_mask);

void remicrfp_ec_transfer_free (RemiCrfpEcTransfer *transfer);

void remicrfp_ec_transfer_submit_cmd (RemiCrfpEcTransfer        *transfer,
                                      GCancellable              *cancellable,
                                      RemiCrfpEcTransferCallback callback,
                                      gpointer                   user_data);

void remicrfp_ec_transfer_submit_eventmask (RemiCrfpEcTransfer        *transfer,
                                            GCancellable              *cancellable,
                                            RemiCrfpEcTransferCallback callback,
                                            gpointer                   user_data);

gboolean remicrfp_ec_transfer_submit_finish (GAsyncResult *result,
                                             GError      **error);

gboolean remicrfp_ec_transfer_submit_sync (RemiCrfpEcTransfer *transfer,
                                           GError            **error);

void remicrfp_ssm_ec_transfer_cb (RemiCrfpEcTransfer *transfer,
                                  GAsyncResult       *result,
                                  gpointer            user_data);

G_DEFINE_AUTOPTR_CLEANUP_FUNC (RemiCrfpEcTransfer, remicrfp_ec_transfer_free)

G_END_DECLS
