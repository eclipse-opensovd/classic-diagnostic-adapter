# SPDX-FileCopyrightText: 2025 Copyright (c) Contributors to the Eclipse Foundation
#
# See the NOTICE file(s) distributed with this work for additional
# information regarding copyright ownership.
#
# This program and the accompanying materials are made available under the
# terms of the Apache License Version 2.0 which is available at
# https://www.apache.org/licenses/LICENSE-2.0
#
# SPDX-License-Identifier: Apache-2.0

from helper import ref
from odxtools.comparaminstance import ComparamInstance
from odxtools.database import Database


def generate_comparam_refs(
    ecu_name: str,
    logical_address: int,
    gateway_address: int,
    functional_address: int,
    database: Database,
    tester_present_message: str | None = None,
    tester_present_req_resp: str | None = None,
    tester_present_time: str | None = None,
    kline_target_address: int | None = None,
) -> list[ComparamInstance]:
    refs = []

    gw_addr = database.comparam_subsets.get("ISO_13400_2").comparams["CP_DoIPLogicalGatewayAddress"]
    cp_gw = ComparamInstance(
        value=str(gateway_address),
        spec_ref=ref(gw_addr),
        protocol_snref="UDS_Ethernet_DoIP",
    )
    refs.append(cp_gw)

    funct_addr = database.comparam_subsets.get("ISO_13400_2").comparams[
        "CP_DoIPLogicalFunctionalAddress"
    ]
    cp_fa = ComparamInstance(
        value=str(functional_address),
        spec_ref=ref(funct_addr),
        protocol_snref="UDS_Ethernet_DoIP",
    )
    refs.append(cp_fa)

    resp_id = database.comparam_subsets.get("ISO_13400_2").complex_comparams["CP_UniqueRespIdTable"]
    cp_resp = ComparamInstance(
        value=[str(logical_address), str(0), ecu_name],
        spec_ref=ref(resp_id),
        protocol_snref="UDS_Ethernet_DoIP",
    )
    refs.append(cp_resp)

    gw_addr_dobt = database.comparam_subsets.get("ISO_13400_2").comparams[
        "CP_DoIPLogicalGatewayAddress"
    ]
    cp_gw_dobt = ComparamInstance(
        value=str(gateway_address),
        spec_ref=ref(gw_addr_dobt),
        protocol_snref="UDS_Ethernet_DoIP_DOBT",
    )
    refs.append(cp_gw_dobt)

    funct_addr_dobt = database.comparam_subsets.get("ISO_13400_2").comparams[
        "CP_DoIPLogicalFunctionalAddress"
    ]
    cp_fa_dobt = ComparamInstance(
        value=str(functional_address),
        spec_ref=ref(funct_addr_dobt),
        protocol_snref="UDS_Ethernet_DoIP_DOBT",
    )
    refs.append(cp_fa_dobt)

    resp_id_dobt = database.comparam_subsets.get("ISO_13400_2").complex_comparams[
        "CP_UniqueRespIdTable"
    ]
    cp_resp_dobt = ComparamInstance(
        value=[str(logical_address), str(0), ecu_name],
        spec_ref=ref(resp_id_dobt),
        protocol_snref="UDS_Ethernet_DoIP_DOBT",
    )
    refs.append(cp_resp_dobt)

    # Tester-present com-params are only emitted for ECUs that opt in, so other
    # ECUs exercise the CDA's config-default fallback path. They are emitted for
    # every protocol of the ECU, like the DoIP addresses above, because the CDA
    # looks com-params up by its configured protocol (UDS_Ethernet_DoIP_DOBT by
    # default).
    uds = database.comparam_subsets.get("ISO_14229_5")
    protocol_snrefs = ["UDS_Ethernet_DoIP", "UDS_Ethernet_DoIP_DOBT"]
    if kline_target_address is not None:
        protocol_snrefs.append("KWP2000_KLine")
    for protocol_snref in protocol_snrefs:
        if tester_present_message is not None:
            refs.append(
                ComparamInstance(
                    value=tester_present_message,
                    spec_ref=ref(uds.comparams["CP_TesterPresentMessage"]),
                    protocol_snref=protocol_snref,
                )
            )
        if tester_present_req_resp is not None:
            refs.append(
                ComparamInstance(
                    value=tester_present_req_resp,
                    spec_ref=ref(uds.comparams["CP_TesterPresentReqResp"]),
                    protocol_snref=protocol_snref,
                )
            )
        if tester_present_time is not None:
            refs.append(
                ComparamInstance(
                    value=tester_present_time,
                    spec_ref=ref(uds.comparams["CP_TesterPresentTime"]),
                    protocol_snref=protocol_snref,
                )
            )

    # K-Line com-params are only emitted for ECUs that opt in. They belong to the
    # KWP2000_KLine protocol, which the CDA config selects per ECU, so the ECU
    # keeps its DoIP addressing under the default protocol. The protocol also
    # carries an application-layer timing that differs from the config default.
    if kline_target_address is not None:
        kline = database.comparam_subsets.get("ISO_14230_2").comparams
        for spec, value in (
            (kline["CP_PhysReqTargetAddr"], kline_target_address),
            (kline["CP_FuncReqTargetAddr"], 0x33),
            (kline["CP_TesterSourceAddress"], 0xF1),
            (uds.comparams["CP_P6Max"], 2_000_000),
        ):
            refs.append(
                ComparamInstance(
                    value=str(value),
                    spec_ref=ref(spec),
                    protocol_snref="KWP2000_KLine",
                )
            )

    return refs


def generate_minimal_comparam_refs(
    ecu_name: str,
    logical_address: int,
    database: Database,
    protocol_snref: str | None = None,
) -> list[ComparamInstance]:
    """Generate comparam refs with a deliberately wrong gateway address.

    CP_UniqueRespIdTable is emitted so the CDA resolves the ECU logical address
    from the MDD.  CP_DoIPLogicalGatewayAddress is emitted with a *wrong* value
    (0xDEAD) so that integration tests can verify that the CDA's per-ECU config
    override with ``precedence = "Config"`` takes priority over the DB value.

    When *protocol_snref* is given, every ComparamInstance is tagged with that
    protocol short-name so the CDA can match them during normal (non-ignore)
    protocol lookup.
    """
    refs = []

    resp_id = database.comparam_subsets.get("ISO_13400_2").complex_comparams["CP_UniqueRespIdTable"]
    refs.append(
        ComparamInstance(
            value=[str(logical_address), str(0), ecu_name],
            spec_ref=ref(resp_id),
            protocol_snref=protocol_snref,
        )
    )

    gw_addr = database.comparam_subsets.get("ISO_13400_2").comparams["CP_DoIPLogicalGatewayAddress"]
    refs.append(
        ComparamInstance(
            value=str(0xDEAD),
            spec_ref=ref(gw_addr),
            protocol_snref=protocol_snref,
        )
    )

    return refs
