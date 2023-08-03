/*
 * If not stated otherwise in this file or this component's LICENSE file the
 * following copyright and licenses apply:
 *
 * Copyright 2019 RDK Management
 *
 * Licensed under the Apache License, Version 2.0 (the License);
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
*/

#include <assert.h>
#include <iostream>

#include <pthread.h>
#include <sstream>
#include <string>
#include <string.h>
#include <stdint.h>

#include "sec_security.h"       // SecAPI
#include "gst_svp_meta.h"
#include "gst_svp_meta_private.h"
#include "gst_svp_logging.h"

uint32_t svp_allocate_secure_buffers_impl_default(void** ppInBuf, void** ppOutBuf, const uint8_t* pInData, const size_t nDataLen)
{
  SEC_SIZE                  nDataIn   = nDataLen;
  Sec_OpaqueBufferHandle*   pDataIn   = NULL;
  Sec_OpaqueBufferHandle*   pDataOut  = NULL;
  Sec_Result                sec_res   = SEC_RESULT_SUCCESS;

  LOG(eTrace, "AllocateSecureBuffers Creating SVP Buffers");

  if(ppOutBuf != NULL) {
    sec_res = SecOpaqueBuffer_Malloc( nDataIn, &pDataOut);
    if( SEC_RESULT_SUCCESS != sec_res )
    {
      LOG(eError, "SecOpaqueBuffer_Malloc failed for pDataOut!\n");
    }
  }

  if (SEC_RESULT_SUCCESS == sec_res && ppInBuf != NULL) {
    sec_res = SecOpaqueBuffer_Malloc(nDataIn, &pDataIn);
    if( SEC_RESULT_SUCCESS != sec_res )
    {
      if(pDataOut != NULL) SecOpaqueBuffer_Free(pDataOut);
      LOG(eError, "SecOpaqueBuffer_Malloc failed for pDataIn!\n");
    }
  }

  // Buffers allocated, now copy data into inBuf
  if( SEC_RESULT_SUCCESS == sec_res )
  {
    LOG(eTrace, "AllocateSecureBuffers SVP Buffers created");
    if(pDataIn) {
      // Copy input data into the protected memory buffer.
      // For SVP the SecCipher_Process function expects the data to be in
      // the same secure memory buffer as the output
      //LOGW("#CWVMediaKeySession :: AllocateSecureBuffers Copying %d bytes into pDataIn (%p)", nDataIn, pDataIn);
      if (SecOpaqueBuffer_Write(pDataIn, 0, (SEC_BYTE*)pInData, nDataIn)) {
        LOG(eError, "SecOpaqueBuffer_Write failed!!!\n\n");
        if (pDataIn) {
            SecOpaqueBuffer_Free(pDataIn);
        }
        if(pDataOut) {
          SecOpaqueBuffer_Free(pDataOut);
        }
        pDataIn = NULL;
        pDataOut = NULL;
      }
      else {
        LOG(eTrace, "AllocateSecureBuffers Copied %d bytes into pDataIn (%p)", nDataIn, pDataIn);
      }
    }
    else {
      // No pDataIn *** is any of this necessary???
      //LOG(eError, "AllocateSecureBuffers No pInData (%p)", pInData);
      //pDataIn = NULL;
      //pDataOut = NULL;
    }
  }
  else {
    LOG(eError, "OpaqueBuffer Allocation failed");
    if (pDataIn) {
        SecOpaqueBuffer_Free(pDataIn);
    }
    if(pDataOut) {
      SecOpaqueBuffer_Free(pDataOut);
    }
    pDataIn = NULL;
    pDataOut = NULL;
  }

  if(ppInBuf)   *ppInBuf  = pDataIn;
  if(ppOutBuf)  *ppOutBuf = pDataOut;

  return 1;
}

uint32_t svp_release_secure_buffers_impl_default(void* pInBuf, void* pOutBuf, uint8_t* pDataOut, size_t nDataOutMax, void* pContext)
{
  uint32_t retVal = 0;

  void* secToken = NULL;
  svp_buffer_alloc_token(&secToken);
  svp_buffer_to_token(pContext, pOutBuf, secToken);

  memcpy((void *)pDataOut, secToken, svp_token_size());
  svp_buffer_free_token(secToken);

  // Sec_ProtectedMemHandle* svpHandle;
  // If we free the pOutBuf here will will crash due to double free (Realtek US).
  // Playback was testes for 2+ hours with out apparent memory leak.
  // SecOpaqueBuffer_Release((Sec_OpaqueBufferHandle*)pOutBuf, &svpHandle);

  if( pInBuf != NULL) {
    SecOpaqueBuffer_Free((Sec_OpaqueBufferHandle*)pInBuf);
  }

  return retVal;
}
