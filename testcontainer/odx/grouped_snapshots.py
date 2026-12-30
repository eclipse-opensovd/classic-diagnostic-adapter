# SPDX-FileCopyrightText: 2026 Copyright (c) Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0
"""Synthetic ENV-DATA snapshot layout for the FSNR2000 fixture."""

from helper import derived_id, find_dop_by_shortname, ref
from odxtools.compumethods.compucategory import CompuCategory
from odxtools.compumethods.compumethod import CompuMethod
from odxtools.dataobjectproperty import DataObjectProperty
from odxtools.endofpdufield import EndOfPduField
from odxtools.environmentdata import EnvironmentData
from odxtools.environmentdatadescription import EnvironmentDataDescription
from odxtools.nameditemlist import NamedItemList
from odxtools.odxtypes import DataType
from odxtools.parameters.physicalconstantparameter import PhysicalConstantParameter
from odxtools.parameters.valueparameter import ValueParameter
from odxtools.physicaltype import PhysicalType
from odxtools.standardlengthtype import StandardLengthType
from odxtools.structure import Structure


def create_grouped_snapshot_records(dlr, record_number_dop):
    spec = dlr.diag_data_dictionary_spec
    byte = find_dop_by_shortname(dlr, "IDENTICAL_UINT_8")
    word = find_dop_by_shortname(dlr, "IDENTICAL_UINT_16")
    count = DataObjectProperty(
        odx_id=derived_id(dlr, "DOP.SnapshotIdentifierCount"),
        short_name="SnapshotIdentifierCount",
        diag_coded_type=StandardLengthType(base_data_type=DataType.A_BYTEFIELD, bit_length=8),
        physical_type=PhysicalType(base_data_type=DataType.A_BYTEFIELD),
        compu_method=CompuMethod(
            category=CompuCategory.IDENTICAL,
            physical_type=DataType.A_BYTEFIELD,
            internal_type=DataType.A_BYTEFIELD,
        ),
    )
    spec.data_object_props.append(count)

    def value(name, dop, position):
        return ValueParameter(short_name=name, byte_position=position, dop_ref=ref(dop))

    pair = Structure(
        odx_id=derived_id(dlr, "STRUCT.SnapshotPair"),
        short_name="SnapshotPair",
        byte_size=2,
        parameters=NamedItemList([value("left", byte, 0), value("right", byte, 1)]),
    )
    spec.structures.append(pair)

    def marker(name, code, position):
        return PhysicalConstantParameter(
            short_name=name,
            byte_position=position,
            dop_ref=ref(word),
            physical_constant_value_raw=str(code),
        )

    env = EnvironmentData(
        odx_id=derived_id(dlr, "ENV.SnapshotGroups"),
        short_name="SnapshotGroups",
        parameters=NamedItemList(
            [
                marker("First", 0xF101, 0),
                value("value", byte, 2),
                value("nested", pair, 3),
                marker("Second", 0xF102, 5),
                value("second_value", byte, 7),
            ]
        ),
    )
    spec.env_datas.append(env)
    desc = EnvironmentDataDescription(
        odx_id=derived_id(dlr, "ENV_DESC.SnapshotGroups"),
        short_name="SnapshotGroupsDescription",
        param_snref="DTCRecord",
        env_data_refs=[ref(env)],
    )
    spec.env_data_descs.append(desc)
    record = Structure(
        odx_id=derived_id(dlr, "STRUCT.GroupedSnapshotRecord"),
        short_name="GroupedSnapshotRecord",
        parameters=NamedItemList(
            [
                value("Record_Numbers", record_number_dop, 0),
                value("DTCSnapshotRecordNumberOfIdentifiers", count, 1),
                value("DTCSnapshotRecordData", desc, 2),
            ]
        ),
    )
    spec.structures.append(record)
    records = EndOfPduField(
        odx_id=derived_id(dlr, "EndOfPdu.GroupedSnapshotRecords"),
        short_name="GroupedSnapshotRecords",
        structure_ref=ref(record),
    )
    spec.end_of_pdu_fields.append(records)
    return records
