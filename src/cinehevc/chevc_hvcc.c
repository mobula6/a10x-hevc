/* SPDX-License-Identifier: MIT */
/*
 * chevc_hvcc.c -- ISO/IEC 14496-15 HEVCDecoderConfigurationRecord ("hvcC")
 * parser.  Pure syntax parsing; parameter-set installation is done by the
 * parser (chevc_parser.c).
 */
#include <string.h>

#include "chevc_internal.h"

static uint32_t rd_be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint16_t rd_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

chevc_status chevc_hvcc_parse(const uint8_t *data, size_t size, chevc_hvcc_info *out_info)
{
    size_t off;
    uint32_t i;

    if (data == NULL || out_info == NULL)
        return CHEVC_ERR_INVALID_ARGUMENT;
    memset(out_info, 0, sizeof(*out_info));
    out_info->struct_size = (uint32_t)sizeof(*out_info);

    if (size < 23u)
        return CHEVC_ERR_INVALID_BITSTREAM;
    if (data[0] != 1u)
        return CHEVC_ERR_INVALID_BITSTREAM;

    out_info->configuration_version = data[0];
    out_info->profile_space = (uint8_t)((data[1] >> 6) & 0x03u);
    out_info->tier_flag = (uint8_t)((data[1] >> 5) & 0x01u);
    out_info->profile_idc = (uint8_t)(data[1] & 0x1Fu);
    out_info->profile_compatibility_flags = rd_be32(data + 2);
    memcpy(out_info->constraint_indicator_flags, data + 6, 6);
    out_info->level_idc = data[12];
    out_info->min_spatial_segmentation_idc =
        (uint16_t)((((uint16_t)data[13] & 0x0Fu) << 8) | (uint16_t)data[14]);
    out_info->parallelism_type = (uint8_t)(data[15] & 0x03u);
    out_info->chroma_format_idc = (uint8_t)(data[16] & 0x03u);
    out_info->bit_depth_luma_minus8 = (uint8_t)(data[17] & 0x07u);
    out_info->bit_depth_chroma_minus8 = (uint8_t)(data[18] & 0x07u);
    out_info->avg_frame_rate = rd_be16(data + 19);
    out_info->constant_frame_rate = (uint8_t)((data[21] >> 6) & 0x03u);
    out_info->num_temporal_layers = (uint8_t)((data[21] >> 3) & 0x07u);
    out_info->temporal_id_nested = (uint8_t)((data[21] >> 2) & 0x01u);
    out_info->length_size_minus_one = (uint8_t)(data[21] & 0x03u);
    if (out_info->length_size_minus_one == 2u)
        return CHEVC_ERR_INVALID_BITSTREAM; /* reserved value */
    out_info->num_arrays = data[22];
    if ((uint32_t)out_info->num_arrays > CHEVC_HVCC_MAX_ARRAYS)
        return CHEVC_ERR_LIMIT_EXCEEDED;

    off = 23u;
    for (i = 0; i < (uint32_t)out_info->num_arrays; i++) {
        uint8_t ah;
        uint16_t count;
        uint16_t j;

        if (size - off < 3u)
            return CHEVC_ERR_INVALID_BITSTREAM;
        ah = data[off];
        count = rd_be16(data + off + 1u);
        off += 3u;
        out_info->arrays[i].array_completeness = (uint8_t)((ah >> 7) & 0x01u);
        out_info->arrays[i].nal_unit_type = (uint8_t)(ah & 0x3Fu);
        out_info->arrays[i].num_nalus = count;
        for (j = 0; j < count; j++) {
            uint16_t nal_len;

            if (size - off < 2u)
                return CHEVC_ERR_INVALID_BITSTREAM;
            nal_len = rd_be16(data + off);
            off += 2u;
            if ((size_t)nal_len > size - off)
                return CHEVC_ERR_INVALID_BITSTREAM;
            off += (size_t)nal_len;
        }
    }
    return CHEVC_OK;
}
