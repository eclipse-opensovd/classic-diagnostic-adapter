/*
 * SPDX-FileCopyrightText: 2026 Copyright (c) Contributors to the Eclipse Foundation
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information regarding copyright ownership.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Apache License Version 2.0 which is available at
 * https://www.apache.org/licenses/LICENSE-2.0
 *
 * SPDX-License-Identifier: Apache-2.0
 */

//! Factory helpers for constructing [`EcuManager`] instances in tests.

use std::sync::Arc;

use cda_interfaces::{
    Connectivity, EcuManagerType, Protocol, VariantState,
    datatypes::{ComParams, DatabaseNamingConvention},
    util::std_ext,
};
use cda_plugin_security::{DefaultSecurityPluginData, SecurityPlugin};

use crate::diag_kernel::ecumanager::{EcuManager, EcuManagerConfig};

pub(crate) const TEST_DIAG_LAYER: &str = "TestLayer";
pub(crate) const SID_PARM_NAME: &str = "sid";

/// Build a default [`EcuManager`] from the given database.
///
/// The manager is set up with [`TEST_DIAG_LAYER`] as the active variant and
/// `variant_index = Some(0)`.  It does **not** go through `set_variant` so no
/// state charts are built - this is intentional for unit tests.
pub(crate) fn new_ecu_manager(
    db: cda_database::datatypes::DiagnosticDatabase,
) -> EcuManager<DefaultSecurityPluginData> {
    new_ecu_manager_with_plugin(db)
}

/// Same as [`new_ecu_manager`], for tests that need a specific security plugin type.
pub(crate) fn new_ecu_manager_with_plugin<S: SecurityPlugin>(
    db: cda_database::datatypes::DiagnosticDatabase,
) -> EcuManager<S> {
    let manager = EcuManager::new(
        db,
        Protocol::default(),
        &ComParams::default(),
        DatabaseNamingConvention::default(),
        EcuManagerConfig {
            type_: EcuManagerType::Ecu,
            fallback_to_base_variant: true,
            strict_parameter_validation: false,
        },
        &cda_interfaces::FunctionalDescriptionConfig {
            description_database: "functional_groups".to_owned(),
            enabled_functional_groups: None,
            protocol_position: cda_interfaces::datatypes::DiagnosticServiceAffixPosition::Suffix,
        },
        Arc::new(cda_database::EmbeddedFileStore::new(
            String::new(),
            Vec::new(),
        )),
    )
    .expect("Failed to create EcuManager");

    // not using set_variant here, because that would require us to build state charts etc.
    {
        let mut ecu_state = std_ext::lock_write(&manager.runtime_state.ecu_state);
        ecu_state.connectivity = Connectivity::Online;
        ecu_state.variant_state = VariantState::Detected {
            name: TEST_DIAG_LAYER.to_owned(),
            is_base_variant: true,
            is_fallback: false,
        };
        ecu_state.variant_index = Some(0);
    }

    manager
}

/// Build a default [`EcuManager`] from the given database without the
/// base-variant / fallback behaviour.
pub(crate) fn new_ecu_manager_no_base_fallback(
    db: cda_database::datatypes::DiagnosticDatabase,
) -> EcuManager<DefaultSecurityPluginData> {
    EcuManager::new(
        db,
        Protocol::default(),
        &ComParams::default(),
        DatabaseNamingConvention::default(),
        EcuManagerConfig {
            type_: EcuManagerType::Ecu,
            fallback_to_base_variant: false,
            strict_parameter_validation: false,
        },
        &cda_interfaces::FunctionalDescriptionConfig {
            description_database: "functional_groups".to_owned(),
            enabled_functional_groups: None,
            protocol_position: cda_interfaces::datatypes::DiagnosticServiceAffixPosition::Suffix,
        },
        Arc::new(cda_database::EmbeddedFileStore::new(
            String::new(),
            Vec::new(),
        )),
    )
    .unwrap()
}

use cda_database::{
    datatypes,
    datatypes::{
        CompuCategory, DataType, DiagCodedTypeVariant, Limit, ResponseType,
        database_builder::{
            DiagClassType, DiagCommParams, DiagLayerParams, DopType, EcuDataBuilder, EcuDataParams,
            SpecificDOPData,
        },
    },
};
use cda_interfaces::{
    DiagCommType, UDS_ID_RESPONSE_BITMASK, datatypes::Semantics, service_ids, subfunction_ids,
};
use flatbuffers::WIPOffset;

use crate::diag_kernel::test_utils::{
    db_builder::{finish_db, finish_db_with_functional_groups},
    mdd_type_builder::{
        create_pos_response_with_param, create_sid_only_request, create_sid_param, new_diag_comm,
        new_diag_service,
    },
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EndOfPduStructureType {
    FixedSize,
    LeadingLengthDop,
}

/// Whether the service's security `state_transition_ref` should use the
/// `Locked -> Extended` or `Extended -> Programming` transition.
#[derive(Copy, Clone)]
pub(crate) enum ServiceSecurityTransition {
    /// Service references `LockedSecurity -> ExtendedSecurity`.
    /// The default state (`LockedSecurity`) is also the transition source,
    /// so it is always implicitly allowed.
    LockedToExtended,
    /// Service references `ExtendedSecurity -> ProgrammingSecurity`.
    /// The default state (`LockedSecurity`) is NOT a transition source,
    /// which means it can be rejected.
    ExtendedToProgramming,
}

/// Creates an ECU manager whose database contains a functional group named `"MixedGroup"`
/// with one `ReadDataByIdentifier` service (`"ReadService"`) and one
/// `WriteDataByIdentifier` service (`"WriteService"`).
pub(crate) fn create_ecu_manager_with_mixed_functional_group()
-> crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData> {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);

    // Create a READ_DATA_BY_IDENTIFIER service
    let read_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: "ReadService",
        long_name: Some("Read Service"),
        semantic: Some("DATA"),
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let read_request = create_sid_only_request!(db_builder, service_ids::READ_DATA_BY_IDENTIFIER);
    let read_service = new_diag_service!(db_builder, read_diag_comm, read_request, vec![], vec![]);

    // Create a WRITE_DATA_BY_IDENTIFIER service
    let write_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: "WriteService",
        long_name: Some("Write Service"),
        semantic: Some("DATA"),
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let write_request = create_sid_only_request!(db_builder, service_ids::WRITE_DATA_BY_IDENTIFIER);
    let write_service =
        new_diag_service!(db_builder, write_diag_comm, write_request, vec![], vec![]);

    let fg_diag_layer = db_builder.create_diag_layer(DiagLayerParams {
        short_name: "MixedGroup",
        diag_services: Some(vec![read_service, write_service]),
        ..Default::default()
    });
    let fg = db_builder.create_functional_group(fg_diag_layer, None);

    let db = finish_db_with_functional_groups!(db_builder, protocol, vec![], vec![fg]);
    new_ecu_manager(db)
}

/// Creates an ECU manager with a diagnostic service containing a `DynamicLengthField` DOP.
///
/// # Database contents:
/// - **Service**: `TestDynamicLengthFieldService` (SID: 0x2E - `WriteDataByIdentifier`)
/// - **Request**: Contains a `num_items` parameter (u8) that specifies the count
/// - **Response**: Contains a `dynamic_length_field_dop`
///   that repeats a structure based on `num_items`
///   - Each repeated structure contains `item_param` (u16)
/// - **DOPs**: `NormalDOP` for `num_items`, `DynamicLengthField` DOP for response
#[allow(
    clippy::too_many_lines,
    reason = "Test data creation should be kept together for readability"
)]
pub(crate) fn create_ecu_manager_with_dynamic_length_field_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    create_ecu_manager_with_dynamic_length_field_service_and_count_compu(None)
}

/// Same as [`create_ecu_manager_with_dynamic_length_field_service`], but the item count
/// DOP uses a `LINEAR` compu method `phys = offset + factor * internal` if given.
pub(crate) fn create_ecu_manager_with_dynamic_length_field_service_and_count_compu(
    linear_count_compu: Option<(f64, f64)>,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    // Create DOPs for structure parameters
    let num_items_compu = match linear_count_compu {
        Some((offset, factor)) => db_builder.create_linear_compu_method(offset, factor, 1.0),
        None => compu_identical,
    };
    let num_items_dop =
        db_builder.create_regular_normal_dop("num_items_dop", u8_diag_type, num_items_compu);

    // Create the structure for the repeated item
    let repeated_struct = {
        let item_param_dop =
            db_builder.create_regular_normal_dop("item_param_dop", u16_diag_type, compu_identical);

        // Create parameter for the repeated item
        let item_param = db_builder.create_value_param("item_param", item_param_dop, 0, 0);
        db_builder.create_structure(Some(vec![item_param]), Some(2), true)
    };

    let dynamic_length_field_dop = {
        // Create DynamicLengthField DoP
        let dynamic_length_field_dop_specific_data = db_builder
            .create_dynamic_length_specific_dop_data(1, 0, 0, num_items_dop, Some(repeated_struct))
            .value_offset();

        db_builder.create_dop(
            *DopType::REGULAR,
            Some("dynamic_length_field_dop"),
            None,
            *SpecificDOPData::DynamicLengthField,
            Some(dynamic_length_field_dop_specific_data),
        )
    };

    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestDynamicLengthFieldService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let request_num_items_param =
            db_builder.create_value_param("num_items", num_items_dop, 1, 0);
        db_builder.create_request(Some(vec![sid_param, request_num_items_param]), None)
    };

    // Build response
    let pos_response = create_pos_response_with_param!(
        db_builder,
        sid,
        "pos_response_param",
        dynamic_length_field_dop,
        1
    );

    let neg_response = {
        let nack_param = db_builder.create_coded_const_param(
            "test_service_nack",
            &service_ids::NEGATIVE_RESPONSE.to_string(),
            0,
            0,
            8,
            DataType::UInt32,
        );
        let sid_param = db_builder.create_coded_const_param(
            "test_service_neg_sid",
            &sid.to_string(),
            1,
            0,
            8,
            DataType::UInt32,
        );
        db_builder.create_response(
            ResponseType::Negative,
            Some(vec![nack_param, sid_param]),
            None,
        )
    };

    let diag_service = new_diag_service!(
        db_builder,
        diag_comm,
        request,
        vec![pos_response],
        vec![neg_response]
    );

    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Configurations),
        sid,
    )
}

/// Creates an ECU manager with a service
/// containing different parameter types for metadata testing.
///
/// # Database contents:
/// - **Service**: `RDBI_TestService` (SID: 0x22 - `ReadDataByIdentifier`)
/// - **Request**: Contains three parameter types:
///   - `sid`: CODED-CONST parameter (value: "34")
///   - `RDBI_DID`: CODED-CONST parameter (value: "0xF190" = 61840)
///   - `data`: VALUE parameter (u16)
/// - **Response**: Contains positive response SID
///
/// This helper is used to test parameter metadata extraction, including
/// distinguishing between CODED-CONST and VALUE parameter types.
pub(crate) fn create_ecu_manager_with_parameter_metadata()
-> crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData> {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);

    // Create a service with CODED-CONST parameters
    let sid = service_ids::READ_DATA_BY_IDENTIFIER;
    let dc_name = "TestService";

    // Create DOP for VALUE parameter
    let value_dop =
        db_builder.create_regular_normal_dop("value_dop", u16_diag_type, compu_identical);

    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    // Create request with CODED-CONST and VALUE parameters
    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let did_param =
            db_builder.create_coded_const_param("DID", "0xF190", 1, 0, 16, DataType::UInt32);
        let value_param = db_builder.create_value_param("data", value_dop, 3, 0);
        db_builder.create_request(Some(vec![sid_param, did_param, value_param]), None)
    };

    let pos_response = {
        let sid_param = create_sid_param!(db_builder, "pos_sid", (sid + UDS_ID_RESPONSE_BITMASK));
        db_builder.create_response(ResponseType::Positive, Some(vec![sid_param]), None)
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    new_ecu_manager(db)
}

#[derive(Clone, Copy)]
pub(crate) struct InvalidInternalConstrServiceOptions {
    pub(crate) interval_type: datatypes::IntervalType,
    pub(crate) linear: bool,
    pub(crate) length_key: bool,
}

pub(crate) fn create_ecu_manager_with_invalid_internal_constr_service(
    options: InvalidInternalConstrServiceOptions,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    create_ecu_manager_with_typed_invalid_internal_constr_service(options, DataType::UInt32)
}

pub(crate) fn create_ecu_manager_with_bytefield_invalid_internal_constr_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    create_ecu_manager_with_typed_invalid_internal_constr_service(
        InvalidInternalConstrServiceOptions {
            interval_type: datatypes::IntervalType::Open,
            linear: false,
            length_key: false,
        },
        DataType::ByteField,
    )
}

fn create_ecu_manager_with_typed_invalid_internal_constr_service(
    options: InvalidInternalConstrServiceOptions,
    data_type: DataType,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_method = if options.linear {
        db_builder.create_linear_compu_method(10.0, 2.0, 1.0)
    } else {
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None)
    };
    let diag_type = db_builder.create_diag_coded_type_standard_length(8, data_type);
    let (lower, upper) = if data_type == DataType::ByteField {
        ("0x05", "0x0a")
    } else {
        ("5", "10")
    };
    let internal_constr = db_builder.create_internal_constr(
        None,
        None,
        &[datatypes::InternalScaleConstraint {
            lower_limit: Some(Limit {
                value: lower.to_owned(),
                interval_type: options.interval_type,
            }),
            upper_limit: Some(Limit {
                value: upper.to_owned(),
                interval_type: options.interval_type,
            }),
        }],
    );
    let value_dop = db_builder.create_regular_normal_dop_with_internal_constr(
        "value_dop",
        diag_type,
        compu_method,
        internal_constr,
    );

    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "InvalidInternalConstrService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);
    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let value_param = if options.length_key {
            db_builder.create_length_key_param("value", value_dop, 1, 0)
        } else {
            db_builder.create_value_param("value", value_dop, 1, 0)
        };
        db_builder.create_request(Some(vec![sid_param, value_param]), None)
    };
    let diag_service = new_diag_service!(db_builder, diag_comm, request, vec![], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);

    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Configurations),
        sid,
    )
}

/// Creates an ECU manager with a diagnostic service containing a Structure DOP.
///
/// # Database contents:
/// - **Service**: `TestStructService` (SID: 0x2E - `WriteDataByIdentifier`)
/// - **Request**: Contains a `main_param` that is a Structure DOP
///   - `param1`: u16
///   - `param2`: f32
///   - `param3`: ASCII string (32 bits)
/// - **Structure**: 10 bytes total (2 + 4 + 4)
/// - **DOPs**: `NormalDOPs` for each parameter, wrapped in a Structure DOP
///
/// # Parameters:
/// - `struct_byte_pos`: The byte position where the structure starts in the payload
// allowed because creation of test data should kept together
pub(crate) fn create_ecu_manager_with_struct_service(
    struct_byte_pos: u32,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
    u32,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    // Create the structure with parameters
    let (structure_dop, structure_byte_len) = {
        let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
        let f32_diag_type =
            db_builder.create_diag_coded_type_standard_length(32, DataType::Float32);
        let ascii_diag_type =
            db_builder.create_diag_coded_type_standard_length(32, DataType::AsciiString);

        // Create DOPs for structure parameters
        let param1_dop =
            db_builder.create_regular_normal_dop("param1_dop", u16_diag_type, compu_identical);
        let param2_dop =
            db_builder.create_regular_normal_dop("param2_dop", f32_diag_type, compu_identical);
        let param3_dop =
            db_builder.create_regular_normal_dop("param3_dop", ascii_diag_type, compu_identical);

        // Create parameters for the structure
        let struct_param1 = db_builder.create_value_param("param1", param1_dop, 0, 0);
        let struct_param2 = db_builder.create_value_param("param2", param2_dop, 2, 0);
        let struct_param3 = db_builder.create_value_param("param3", param3_dop, 6, 0);

        let struct_byte_len = 10; // 2 + 4 + 4 bytes
        let structure = db_builder.create_structure(
            Some(vec![struct_param1, struct_param2, struct_param3]),
            Some(struct_byte_len),
            true,
        );

        // Wrap the structure in a DOP
        (
            db_builder.create_structure_dop("test_structure_dop", structure),
            struct_byte_len,
        )
    };

    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestStructService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let main_param =
            db_builder.create_value_param("main_param", structure_dop, struct_byte_pos, 0);
        db_builder.create_request(Some(vec![sid_param, main_param]), None)
    };

    let diag_service = new_diag_service!(db_builder, diag_comm, request, vec![], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Configurations),
        sid,
        structure_byte_len,
    )
}

/// Creates an ECU manager with a request containing a structure at byte 1:
/// - `marker`: 8 bit CODED-CONST 0xAB at struct byte 0
/// - `value`: u16 VALUE at struct byte 1
pub(crate) fn create_ecu_manager_with_coded_const_in_struct_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    let structure_dop = {
        let u16_dct = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
        let value_dop = db_builder.create_regular_normal_dop("value_dop", u16_dct, compu_identical);
        let marker =
            db_builder.create_coded_const_param("marker", "171", 0, 0, 8, DataType::UInt32);
        let value = db_builder.create_value_param("value", value_dop, 1, 0);
        let structure = db_builder.create_structure(Some(vec![marker, value]), Some(3), true);
        db_builder.create_structure_dop("const_struct_dop", structure)
    };

    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestCodedConstInStruct";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let main_param = db_builder.create_value_param("main_param", structure_dop, 1, 0);
        db_builder.create_request(Some(vec![sid_param, main_param]), None)
    };

    let diag_service = new_diag_service!(db_builder, diag_comm, request, vec![], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Configurations),
        sid,
    )
}

/// Creates an ECU manager with a MUX service that includes a default case.
///
/// # Database contents:
/// - **Service**: `TestMuxService` (SID: `ReadDataByIdentifier` - 0x22)
/// - **MUX DOP**: Multiplexer with switch key and cases
///   - **Switch key**: u16 at byte position 0
///   - **Case 1** (range 1-10): Contains f32 and u8 parameters
///   - **Case 2** (range 11-600): Contains i16 and ASCII string parameters
///   - **Case 3** (string "test"): No structure
///   - **Default case**: Contains `default_structure_param_1` (u8)
/// - **Request and Response**: Both contain the MUX parameter
pub(crate) fn create_ecu_manager_with_mux_service_and_default_case() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    // Create DOP for default structure parameter
    let default_structure_param_1 = {
        let default_structure_param_1_dop = db_builder.create_regular_normal_dop(
            "default_structure_param_1_dop",
            u8_diag_type,
            compu_identical,
        );
        db_builder.create_value_param(
            "default_structure_param_1",
            default_structure_param_1_dop,
            0,
            0,
        )
    };

    // Create default structure
    let default_structure =
        db_builder.create_structure(Some(vec![default_structure_param_1]), Some(1), true);
    let default_case = db_builder.create_default_case("default_case", Some(default_structure));

    create_ecu_manager_with_mux_service(Some(db_builder), None, Some(default_case))
}

/// Creates an ECU manager with a MUX (multiplexer) service.
///
/// # Database contents:
/// - **Service**: `TestMuxService` (SID: `ReadDataByIdentifier` - 0x22)
/// - **MUX DOP**: Multiplexer with configurable switch key and cases
///   - **Switch key**: Configurable via parameter, defaults to u16 at byte position 0
///   - **Case 1** (range 1-10):
///     - `mux_1_case_1_param_1`: f32 at byte 0
///     - `mux_1_case_1_param_2`: u8 at byte 4
///   - **Case 2** (range 11-600):
///     - `mux_1_case_2_param_1`: i16 at byte 1
///     - `mux_1_case_2_param_2`: ASCII string (32 bits) at byte 4
///   - **Case 3** (string "test"): No structure
///   - **Default case**: Optional, configurable via parameter
/// - **Request and Response**: Both contain the MUX parameter at byte position 2
///
/// # Parameters:
/// - `db_builder`: Optional pre-configured builder (creates new if None)
/// - `switch_key`: Optional custom switch key (creates default u16 if None)
/// - `default_case`: Optional default case for unmatched switch values
// allowed because creation of test data should kept together
pub(crate) fn create_ecu_manager_with_mux_service(
    db_builder: Option<EcuDataBuilder>,
    switch_key: Option<WIPOffset<datatypes::database_builder::SwitchKey>>,
    default_case: Option<WIPOffset<datatypes::database_builder::DefaultCase>>,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = db_builder.unwrap_or_default();

    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
    let i16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::Int32);
    let f32_diag_type = db_builder.create_diag_coded_type_standard_length(32, DataType::Float32);
    let ascii_diag_type =
        db_builder.create_diag_coded_type_standard_length(32, DataType::AsciiString);
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    // Create DOPs for case 1 parameters
    let mux_1_case_1_params_dop_1 = db_builder.create_regular_normal_dop(
        "mux_1_case_1_params_dop_1",
        f32_diag_type,
        compu_identical,
    );
    let mux_1_case_1_params_dop_2 = db_builder.create_regular_normal_dop(
        "mux_1_case_1_params_dop_2",
        u8_diag_type,
        compu_identical,
    );

    // Create DOPs for case 2 parameters
    let mux_1_case_2_params_dop_1 = db_builder.create_regular_normal_dop(
        "mux_1_case_2_params_dop_1",
        i16_diag_type,
        compu_identical,
    );
    let mux_1_case_2_params_dop_2 = db_builder.create_regular_normal_dop(
        "mux_1_case_2_params_dop_2",
        ascii_diag_type,
        compu_identical,
    );

    // Create parameters for case 1
    let mux_1_case_1_param_1 =
        db_builder.create_value_param("mux_1_case_1_param_1", mux_1_case_1_params_dop_1, 0, 0);
    let mux_1_case_1_param_2 =
        db_builder.create_value_param("mux_1_case_1_param_2", mux_1_case_1_params_dop_2, 4, 0);

    // Create parameters for case 2
    let mux_1_case_2_param_1 =
        db_builder.create_value_param("mux_1_case_2_param_1", mux_1_case_2_params_dop_1, 1, 0);
    let mux_1_case_2_param_2 =
        db_builder.create_value_param("mux_1_case_2_param_2", mux_1_case_2_params_dop_2, 4, 0);

    // Create structures
    let mux_1_case_1_structure = db_builder.create_structure(
        Some(vec![mux_1_case_1_param_1, mux_1_case_1_param_2]),
        Some(7),
        true,
    );

    let mux_1_case_2_structure = db_builder.create_structure(
        Some(vec![mux_1_case_2_param_1, mux_1_case_2_param_2]),
        Some(7),
        true,
    );

    // Create cases using the new helper method
    let mux_1_case_1 = db_builder.create_case(
        "mux_1_case_1",
        Some(Limit {
            value: 1.0.to_string(),
            interval_type: datatypes::IntervalType::Infinite,
        }),
        Some(Limit {
            value: 10.0.to_string(),
            interval_type: datatypes::IntervalType::Infinite,
        }),
        Some(mux_1_case_1_structure),
    );

    let mux_1_case_2 = db_builder.create_case(
        "mux_1_case_2",
        Some(Limit {
            value: 11.0.to_string(),
            interval_type: datatypes::IntervalType::Infinite,
        }),
        Some(Limit {
            value: 600.0.to_string(),
            interval_type: datatypes::IntervalType::Infinite,
        }),
        Some(mux_1_case_2_structure),
    );

    let mux_1_case_3 = db_builder.create_case(
        "mux_1_case_3",
        Some(Limit {
            value: "test".to_owned(),
            interval_type: datatypes::IntervalType::Infinite,
        }),
        None,
        None,
    );

    // Create switch key if not provided
    let mux_1_switch_key = switch_key.unwrap_or_else(|| {
        let switch_key_dop =
            db_builder.create_regular_normal_dop("switch_key_dop", u16_diag_type, compu_identical);
        db_builder.create_switch_key(0, Some(0), Some(switch_key_dop))
    });

    let cases = vec![mux_1_case_1, mux_1_case_2, mux_1_case_3];

    // Create mux DOP specific data
    let mux_dop = db_builder.create_mux_dop(
        "mux_dop",
        2,
        Some(mux_1_switch_key),
        default_case,
        Some(cases),
        true,
    );

    let sid = service_ids::READ_DATA_BY_IDENTIFIER;
    let dc_name = "TestMuxService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    // Create request with mux parameter
    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let mux_param = db_builder.create_value_param("mux_1_param", mux_dop, 2, 0);
        db_builder.create_request(Some(vec![sid_param, mux_param]), None)
    };

    // Create response with mux parameter
    let pos_response = create_pos_response_with_param!(db_builder, sid, "mux_1_param", mux_dop, 2);

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Data),
        sid,
    )
}

/// Creates an ECU manager with an `EndOfPdu` service for variable-length repeated structures.
///
/// # Database contents:
/// - **Service**: `TestEndOfPduService` (SID: `ReadDataByIdentifier` - 0x22)
/// - **Request**: Simple request with only SID
/// - **Response**: Contains an `end_pdu_param` with `EndOfPdu` DOP
///   - Repeats a structure until end of payload
///   - **Structure type** (configurable):
///     - **`FixedSize`**: Each item is 3 bytes
///       - `item_param1`: u8 at byte 0
///       - `item_param2`: u16 at byte 1
///     - **`LeadingLengthDop`**: Variable-size items with 8-bit length prefix
///       - `data`: `ByteField` with leading length info
///   - **Constraints**:
///   - `min_items`: Minimum number of items required
///   - `max_items`: Optional maximum number of items allowed
///
/// # Parameters:
/// - `min_items`: Minimum number of structures required
/// - `max_items`: Optional maximum number of structures
/// - `structure_type`: Whether structures are fixed-size or have leading length
// allowed because creation of test data should kept together
pub(crate) fn create_ecu_manager_with_end_pdu_service(
    min_items: u32,
    max_items: Option<u32>,
    structure_type: EndOfPduStructureType,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    // Create the structure that will be repeated in EndOfPdu
    let item_structure = match structure_type {
        EndOfPduStructureType::LeadingLengthDop => {
            // Create structure with leading length DOP
            // The DiagCodedType with LeadingLengthInfo handles the length prefix automatically
            let leading_length_diag_type = db_builder.create_diag_coded_type(
                None,
                DataType::ByteField,
                true,
                DiagCodedTypeVariant::LeadingLengthInfo(8),
            );

            let data_dop = db_builder.create_regular_normal_dop(
                "data_dop",
                leading_length_diag_type,
                compu_identical,
            );

            let data_param = db_builder.create_value_param("data", data_dop, 0, 0);

            // Create structure with just the data parameter
            db_builder.create_structure(Some(vec![data_param]), None, true)
        }
        EndOfPduStructureType::FixedSize => {
            // Create fixed-size structure
            let item_param1_dop = db_builder.create_regular_normal_dop(
                "item_param1_dop",
                u8_diag_type,
                compu_identical,
            );
            let item_param2_dop = db_builder.create_regular_normal_dop(
                "item_param2_dop",
                u16_diag_type,
                compu_identical,
            );

            // Create parameters for the repeating structure
            let item_param1 = db_builder.create_value_param("item_param1", item_param1_dop, 0, 0);
            let item_param2 = db_builder.create_value_param("item_param2", item_param2_dop, 1, 0);

            // Create the basic structure that will be repeated
            db_builder.create_structure(
                Some(vec![item_param1, item_param2]),
                Some(3), // byte_size: 1 byte + 2 bytes = 3 bytes per item
                true,
            )
        }
    };

    // Create EndOfPdu DOP using the new helper method
    let end_pdu_dop =
        db_builder.create_end_of_pdu_field_dop(min_items, max_items, Some(item_structure));

    let sid = service_ids::READ_DATA_BY_IDENTIFIER;
    let dc_name = "TestEndOfPduService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    // Create request
    let request = create_sid_only_request!(db_builder, sid);

    // Create response with EndOfPdu parameter
    let pos_response =
        create_pos_response_with_param!(db_builder, sid, "end_pdu_param", end_pdu_dop, 1);

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Data),
        sid,
    )
}

/// Creates an ECU manager with a *request* containing a repeated `EndOfPdu` structure
/// with a fixed (`min == max`) item count, where each item is a struct with a single
/// leading-length-prefixed byte field.
///
/// This mirrors the shape of a real-world bidirectional-authentication request where an
/// `EndOfPdu` array parameter with a fixed item count (e.g. `min == max == 2`) is used to
/// submit repeated leading-length-prefixed byte fields on the *request* side (as opposed to
/// [`create_ecu_manager_with_end_pdu_service`], which only exercises the *response*/decode
/// path). It is intended to reproduce bugs where repeated `EndOfPdu` items are encoded at
/// the same absolute byte offset instead of being appended one after another.
///
/// # Database contents:
/// - **Service**: `TestEndOfPduRequestService` (SID: `RoutineControl` - 0x31)
/// - **Request**:
///   - `sid` (`CodedConst`, byte 0)
///   - `repeated_items` (`EndOfPdu` DOP, byte 1), repeating `RepeatedItem`:
///     - `leading_length_field`: `ByteField` with an 8-bit leading length prefix
/// - **Response**: Simple positive response with only SID
///
/// # Parameters:
/// - `min_items` / `max_items`: constraints on the number of `RepeatedItem` entries
pub(crate) fn create_ecu_manager_with_end_pdu_request_service(
    min_items: u32,
    max_items: Option<u32>,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    // RepeatedItem { leading_length_field: <leading-length ByteField> }
    let leading_length_diag_type = db_builder.create_diag_coded_type(
        None,
        DataType::ByteField,
        true,
        DiagCodedTypeVariant::LeadingLengthInfo(8),
    );
    let leading_length_field_dop = db_builder.create_regular_normal_dop(
        "leading_length_field_dop",
        leading_length_diag_type,
        compu_identical,
    );
    let leading_length_field_param =
        db_builder.create_value_param("leading_length_field", leading_length_field_dop, 0, 0);
    let repeated_item_structure =
        db_builder.create_structure(Some(vec![leading_length_field_param]), None, true);

    let end_pdu_dop =
        db_builder.create_end_of_pdu_field_dop(min_items, max_items, Some(repeated_item_structure));

    let sid = service_ids::ROUTINE_CONTROL;
    let dc_name = "TestEndOfPduRequestService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let repeated_items_param =
            db_builder.create_value_param("repeated_items", end_pdu_dop, 1, 0);
        db_builder.create_request(Some(vec![sid_param, repeated_items_param]), None)
    };

    let pos_response = {
        let sid_param = create_sid_param!(db_builder, "test_service_pos_sid", sid);
        db_builder.create_response(ResponseType::Positive, Some(vec![sid_param]), None)
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Operations),
        sid,
    )
}

/// Creates an ECU manager with a DTC (Diagnostic Trouble Code) service.
///
/// # Database contents:
/// - **Service**: `TestDtcService` (SID: 0x19 - `ReadDTCInformation`)
/// - **Request**: Simple request with only SID
/// - **Response**: Contains a `dtc_param` (u32 DTC code)
/// - **DTC**: Single DTC definition
///   - **Code**: 0xDEADBEEF (32-bit)
///   - **Display code**: "P1234" (OBD-II format)
///   - **Fault name**: "`TestFault`"
///   - **Severity**: 2
/// - **DOP**: DTC DOP with 32-bit coded type
pub(crate) fn create_ecu_manager_with_dtc() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
    u32,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u32_diag_type = db_builder.create_diag_coded_type_standard_length(32, DataType::UInt32);
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    let dtc_code = 0xDEAD_BEEF;
    let dtc = db_builder.create_dtc(dtc_code, Some("P1234"), Some("TestFault"), 2);

    let dtc_dop = db_builder.create_dtc_dop(u32_diag_type, Some(vec![dtc]), Some(compu_identical));

    let sid = service_ids::READ_DTC_INFORMATION;
    let dc_name = "TestDtcService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    // Create request
    let request = create_sid_only_request!(db_builder, sid);

    // Create response with DTC parameter
    let pos_response = create_pos_response_with_param!(db_builder, sid, "dtc_param", dtc_dop, 1);

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Faults),
        sid,
        dtc_code,
    )
}

/// Creates an ECU manager with a service that has a DTC param followed by an ENV-DATA-DESC
/// param. The ENV-DATA-DESC selects the right ENV-DATA based on the DTC code and decodes
/// a single `temperature` (u8) parameter from it.
pub(crate) fn create_ecu_manager_with_env_data_desc() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
    u32,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u32_diag_type = db_builder.create_diag_coded_type_standard_length(32, DataType::UInt32);
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let default_protocol = Protocol::default();
    let protocol = db_builder.create_protocol(default_protocol.str(), None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    let dtc_code: u32 = 0x0001_0002;
    let dtc = db_builder.create_dtc(dtc_code, Some("P0001"), Some("TestEnvFault"), 1);
    let dtc_dop = db_builder.create_dtc_dop(u32_diag_type, Some(vec![dtc]), Some(compu_identical));

    // ENV-DATA for dtc_code: contains a single u8 param "temperature"
    let compu_identical2 =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let temp_dop = db_builder.create_regular_normal_dop("temp_dop", u8_diag_type, compu_identical2);
    let temp_param = db_builder.create_value_param("temperature", temp_dop, 0, 0);
    let env_data_dop = db_builder.create_env_data_dop(&[dtc_code], &[temp_param]);

    // ENV-DATA-DESC: selector is "dtc_param"
    let env_data_desc_dop =
        db_builder.create_env_data_desc_dop("env_snapshot", "dtc_param", &[env_data_dop]);

    let sid = service_ids::READ_DTC_INFORMATION;
    let dc_name = "TestEnvDataDescService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = create_sid_only_request!(db_builder, sid);

    let sid_param = create_sid_param!(db_builder, "test_service_pos_sid", sid);
    let dtc_value_param = db_builder.create_value_param("dtc_param", dtc_dop, 1, 0);
    let env_data_value_param =
        db_builder.create_value_param("env_snapshot", env_data_desc_dop, 5, 0);
    let pos_response = db_builder.create_response(
        ResponseType::Positive,
        Some(vec![sid_param, dtc_value_param, env_data_value_param]),
        None,
    );

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Faults),
        sid,
        dtc_code,
    )
}

// StaticField DOP

pub(crate) fn create_ecu_manager_with_static_field_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let default_protocol = Protocol::default();
    let protocol = db_builder.create_protocol(default_protocol.str(), None, None, None);

    let item_dop = db_builder.create_regular_normal_dop("item_dop", u16_diag_type, compu_identical);
    let item_param = db_builder.create_value_param("item_val", item_dop, 0, 0);
    let item_structure = db_builder.create_structure(Some(vec![item_param]), Some(2), true);

    // 3 items, each 2 bytes wide
    let static_field_dop = db_builder.create_static_field_dop(3, 2, item_structure);

    let sid = service_ids::READ_DATA_BY_IDENTIFIER;
    let dc_name = "TestStaticFieldService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);
    let request = create_sid_only_request!(db_builder, sid);
    let pos_response =
        create_pos_response_with_param!(db_builder, sid, "items", static_field_dop, 1);
    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Data),
        sid,
    )
}

// EnvDataDesc wildcard fallback

pub(crate) fn create_ecu_manager_with_env_data_desc_wildcard() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
    u32, // specific_dtc
    u32, // other_dtc (triggers wildcard)
) {
    let mut db_builder = EcuDataBuilder::new();
    let u32_diag_type = db_builder.create_diag_coded_type_standard_length(32, DataType::UInt32);
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let compu_identical2 =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let compu_identical3 =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let default_protocol = Protocol::default();
    let protocol = db_builder.create_protocol(default_protocol.str(), None, None, None);

    let specific_dtc: u32 = 0x0001_0002;
    let other_dtc: u32 = 0x0003_0004;

    let dtc1 = db_builder.create_dtc(specific_dtc, Some("P0001"), Some("SpecificFault"), 1);
    let dtc2 = db_builder.create_dtc(other_dtc, Some("P0002"), Some("OtherFault"), 2);
    let dtc_dop =
        db_builder.create_dtc_dop(u32_diag_type, Some(vec![dtc1, dtc2]), Some(compu_identical));

    let temp_dop = db_builder.create_regular_normal_dop("temp_dop", u8_diag_type, compu_identical2);
    let humidity_dop =
        db_builder.create_regular_normal_dop("humidity_dop", u8_diag_type, compu_identical3);

    // Specific env_data matches only specific_dtc -> reports "temperature"
    let temp_param = db_builder.create_value_param("temperature", temp_dop, 0, 0);
    let specific_env_data_dop = db_builder.create_env_data_dop(&[specific_dtc], &[temp_param]);

    // Wildcard env_data (empty dtc_values) -> reports "humidity"
    let humidity_param = db_builder.create_value_param("humidity", humidity_dop, 0, 0);
    let wildcard_env_data_dop = db_builder.create_env_data_dop(&[], &[humidity_param]);

    let env_data_desc_dop = db_builder.create_env_data_desc_dop(
        "env_snapshot",
        "dtc_param",
        &[specific_env_data_dop, wildcard_env_data_dop],
    );

    let sid = service_ids::READ_DTC_INFORMATION;
    let dc_name = "TestEnvDataDescWildcardService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);
    let request = create_sid_only_request!(db_builder, sid);

    let sid_param = create_sid_param!(db_builder, "test_service_pos_sid", sid);
    let dtc_value_param = db_builder.create_value_param("dtc_param", dtc_dop, 1, 0);
    let env_data_value_param =
        db_builder.create_value_param("env_snapshot", env_data_desc_dop, 5, 0);
    let pos_response = db_builder.create_response(
        ResponseType::Positive,
        Some(vec![sid_param, dtc_value_param, env_data_value_param]),
        None,
    );

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Faults),
        sid,
        specific_dtc,
        other_dtc,
    )
}

pub(crate) fn create_ecu_manager_env_data_no_wildcard() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
    u32, // dtc_in_db (used in payload; no matching env_data)
) {
    let mut db_builder = EcuDataBuilder::new();
    let u32_diag_type = db_builder.create_diag_coded_type_standard_length(32, DataType::UInt32);
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let compu_id = db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let compu_id2 = db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let default_protocol = Protocol::default();
    let protocol = db_builder.create_protocol(default_protocol.str(), None, None, None);

    let dtc_in_db: u32 = 0x0001_AAAA;
    let dtc = db_builder.create_dtc(dtc_in_db, Some("P9999"), Some("SomeFault"), 1);
    let dtc_dop = db_builder.create_dtc_dop(u32_diag_type, Some(vec![dtc]), Some(compu_id));

    // env_data only matches a *different* DTC code; no wildcard
    let temp_dop = db_builder.create_regular_normal_dop("temp_dop", u8_diag_type, compu_id2);
    let temp_param = db_builder.create_value_param("temperature", temp_dop, 0, 0);
    let env_data_dop = db_builder.create_env_data_dop(&[0x0000_1111], &[temp_param]);
    let env_data_desc_dop =
        db_builder.create_env_data_desc_dop("env_snapshot", "dtc_param", &[env_data_dop]);

    let sid = service_ids::READ_DTC_INFORMATION;
    let dc_name = "TestEnvDataNoWildcard";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);
    let request = create_sid_only_request!(db_builder, sid);
    let sid_param = create_sid_param!(db_builder, "test_service_pos_sid", sid);
    let dtc_value_param = db_builder.create_value_param("dtc_param", dtc_dop, 1, 0);
    let env_data_value_param =
        db_builder.create_value_param("env_snapshot", env_data_desc_dop, 5, 0);
    let pos_response = db_builder.create_response(
        ResponseType::Positive,
        Some(vec![sid_param, dtc_value_param, env_data_value_param]),
        None,
    );
    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Faults),
        sid,
        dtc_in_db,
    )
}

// DynamicLengthField: sibling param before DLF with no byte_position

pub(crate) fn create_ecu_manager_dlf_sibling_no_byte_pos() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let compu_identical2 =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let compu_identical3 =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let default_protocol = Protocol::default();
    let protocol = db_builder.create_protocol(default_protocol.str(), None, None, None);

    let sibling_dop =
        db_builder.create_regular_normal_dop("sibling_dop", u8_diag_type, compu_identical);
    let num_items_dop =
        db_builder.create_regular_normal_dop("num_items_dop", u8_diag_type, compu_identical2);

    let item_dop =
        db_builder.create_regular_normal_dop("item_dop", u16_diag_type, compu_identical3);
    let item_param = db_builder.create_value_param("item_val", item_dop, 0, 0);
    let repeated_struct = db_builder.create_structure(Some(vec![item_param]), Some(2), true);

    // The DLF has no BYTE-POSITION, so it starts right after `sibling_val` at byte 2
    // (ISO 22901-1 7.3.5.4). Count and OFFSET are relative to that position:
    // number_of_items_byte_pos=0 -> count at byte 2, offset=1 -> items from byte 3.
    let dlf_specific = db_builder
        .create_dynamic_length_specific_dop_data(1, 0, 0, num_items_dop, Some(repeated_struct))
        .value_offset();
    let dlf_dop = db_builder.create_dop(
        *DopType::REGULAR,
        Some("dlf_dop"),
        None,
        *SpecificDOPData::DynamicLengthField,
        Some(dlf_specific),
    );

    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestDlfSiblingNoBytePosService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);
    let request = create_sid_only_request!(db_builder, sid);

    let pos_response = {
        let sid_param = create_sid_param!(db_builder, "test_service_pos_sid", sid);
        // sibling at explicit byte_pos=1, advances last_read_byte_pos to 2 after decoding
        let sibling_param = db_builder.create_value_param("sibling_val", sibling_dop, 1, 0);
        // DLF with NO explicit byte_position - starts at last_read_byte_pos (byte 2)
        let dlf_param = db_builder.create_value_param_no_byte_pos("dlf_items", dlf_dop);
        db_builder.create_response(
            ResponseType::Positive,
            Some(vec![sid_param, sibling_param, dlf_param]),
            None,
        )
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Configurations),
        sid,
    )
}

/// Creates an ECU manager configured for variant detection testing.
///
/// # Database contents:
/// - **Service**: `ReadVariantData`
///   (SID: `ReadDataByIdentifier` - 0x22, `VARIANT_IDENTIFICATION` class)
/// - **Request**: Simple request with SID
/// - **Response**: Contains `variant_code` parameter (u8)
/// - **Variants**: Two variants with pattern matching
///   - **`BaseVariant`** (`is_base=true`):
///     - Pattern matches when `variant_code` = 0
///     - Contains variant detection service
///     - State charts: Session (`DefaultSession`), Security (Locked)
///   - **`SpecificVariant`** (`is_base=false`):
///     - Pattern matches when `variant_code` = 1
///     - Contains variant detection service
///     - State charts: Session (`DefaultSession`), Security (Locked)
/// - **ECU name**: "`VariantDetectionEcu`"
#[allow(
    clippy::too_many_lines,
    reason = "Test data creation must be kept together for readability"
)] // must be kept together
pub(crate) fn create_ecu_manager_variant_detection(
    fallback_to_base: bool,
) -> crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData> {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let cp_ref = db_builder.create_com_param_ref(None, None, None, Some(protocol), None);

    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    // Create a variant detection service
    let vd_service_sid = service_ids::READ_DATA_BY_IDENTIFIER;
    let vd_service_name = "ReadVariantData";

    // Create DOP for variant code response parameter
    let variant_code_dop =
        db_builder.create_regular_normal_dop("variant_code_dop", u8_diag_type, compu_identical);

    // Create the diagnostic communication
    let vd_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: vd_service_name,
        diag_class_type: DiagClassType::VARIANT_IDENTIFICATION,
        ..Default::default()
    });

    let vd_request = create_sid_only_request!(db_builder, "vd_service_sid", vd_service_sid);

    let vd_pos_response = {
        let sid_param = create_sid_param!(
            db_builder,
            "vd_service_pos_sid",
            (vd_service_sid + UDS_ID_RESPONSE_BITMASK)
        );
        let variant_param = db_builder.create_value_param("variant_code", variant_code_dop, 1, 0);
        db_builder.create_response(
            ResponseType::Positive,
            Some(vec![sid_param, variant_param]),
            None,
        )
    };

    let vd_diag_service = new_diag_service!(
        db_builder,
        vd_diag_comm,
        vd_request,
        vec![vd_pos_response],
        vec![]
    );

    let semantics = Semantics::default();

    // Create state charts for session and security
    let session_state_chart = {
        let default_session_name = "DefaultSession";
        let default_session_state = db_builder.create_state(default_session_name, None);

        db_builder.create_state_chart(
            "Session",
            Some(&semantics.session),
            None,
            Some(default_session_name),
            Some(vec![default_session_state]),
        )
    };

    let security_state_chart = {
        let default_security_name = "Locked";
        let default_security_state = db_builder.create_state(default_security_name, None);

        db_builder.create_state_chart(
            "SecurityAccess",
            Some(&semantics.security),
            None,
            Some(default_security_name),
            Some(vec![default_security_state]),
        )
    };

    let sid_param = create_sid_param!(
        db_builder,
        "vd_service_pos_sid_base",
        (vd_service_sid + UDS_ID_RESPONSE_BITMASK)
    );

    let variant_param = db_builder.create_value_param("variant_code", variant_code_dop, 1, 0);

    let pos_response_variant_code = {
        db_builder.create_response(
            ResponseType::Positive,
            Some(vec![sid_param, variant_param]),
            None,
        )
    };
    let diag_service = new_diag_service!(
        db_builder,
        vd_diag_comm,
        vd_request,
        vec![pos_response_variant_code],
        vec![]
    );

    // Create base variant with pattern matching variant_code = 0
    let base_variant = {
        let matching_param_base =
            db_builder.create_matching_parameter("0", diag_service, variant_param);
        let variant_pattern_base = db_builder.create_variant_pattern(&vec![matching_param_base]);
        let base_diag_layer = db_builder.create_diag_layer(DiagLayerParams {
            short_name: "BaseVariant",
            com_param_refs: Some(vec![cp_ref]),
            diag_services: Some(vec![vd_diag_service]),
            state_charts: Some(vec![session_state_chart, security_state_chart]),
            ..Default::default()
        });
        db_builder.create_variant(
            base_diag_layer,
            true,
            Some(vec![variant_pattern_base]),
            None,
        )
    };

    // Create second variant with pattern matching variant_code = 1
    let specific_variant = {
        let matching_param_base =
            db_builder.create_matching_parameter("1", diag_service, variant_param);
        let variant_pattern_base = db_builder.create_variant_pattern(&vec![matching_param_base]);
        let base_diag_layer = db_builder.create_diag_layer(DiagLayerParams {
            short_name: "SpecificVariant",
            com_param_refs: Some(vec![cp_ref]),
            diag_services: Some(vec![vd_diag_service]),
            state_charts: Some(vec![session_state_chart, security_state_chart]),
            ..Default::default()
        });
        db_builder.create_variant(
            base_diag_layer,
            false,
            Some(vec![variant_pattern_base]),
            None,
        )
    };

    // we need multiple variants, hence cannot use the finish_db! macro,
    // so we finish the db manually here.
    let db = db_builder.finish(EcuDataParams {
        ecu_name: "VariantDetectionEcu",
        revision: "revision_1",
        version: "1.0.0",
        variants: Some(vec![base_variant, specific_variant]),
        ..Default::default()
    });

    if fallback_to_base {
        new_ecu_manager(db)
    } else {
        new_ecu_manager_no_base_fallback(db)
    }
}

/// Creates an `EcuManager` with a service that uses a `PhysConst` parameter with a Normal DOP.
///
/// Service layout (response):
///   byte 0: SID (CODED-CONST)
///   byte 1-2: DID (PHYS-CONST, Normal DOP, u16)
///   byte 3: `data_param` (VALUE, u8)
#[allow(
    clippy::too_many_lines,
    reason = "Test data creation should be kept together for readability"
)]
pub(crate) fn create_ecu_manager_with_phys_const_normal_dop_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    create_ecu_manager_with_phys_const_normal_dop_response(false)
}

pub(crate) fn create_ecu_manager_with_fixed_and_variable_response() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    create_ecu_manager_with_phys_const_normal_dop_response(true)
}

#[allow(
    clippy::too_many_lines,
    reason = "Test data creation should be kept together for readability"
)]
fn create_ecu_manager_with_phys_const_normal_dop_response(
    variable_tail: bool,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    // Create Normal DOP for the PhysConst DID parameter
    let did_dop = {
        let did_dop_specific_data = db_builder
            .create_normal_specific_dop_data(
                Some(compu_identical),
                Some(u16_diag_type),
                None,
                None,
                None,
                None,
            )
            .value_offset();
        db_builder.create_dop(
            *DopType::REGULAR,
            Some("did_dop"),
            None,
            *SpecificDOPData::NormalDOP,
            Some(did_dop_specific_data),
        )
    };

    // Create Normal DOP for the VALUE data parameter
    let data_dop = {
        let data_dop_specific_data = db_builder
            .create_normal_specific_dop_data(
                Some(compu_identical),
                Some(u8_diag_type),
                None,
                None,
                None,
                None,
            )
            .value_offset();
        db_builder.create_dop(
            *DopType::REGULAR,
            Some("data_dop"),
            None,
            *SpecificDOPData::NormalDOP,
            Some(data_dop_specific_data),
        )
    };

    let sid = service_ids::READ_DATA_BY_IDENTIFIER + cda_interfaces::UDS_ID_RESPONSE_BITMASK;
    let dc_name = "TestPhysConstNormalService";
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    // Request: SID (coded const) + DID (phys const)
    let request = {
        let sid_param = create_sid_param!(db_builder, "sid", service_ids::READ_DATA_BY_IDENTIFIER);
        let did_param = db_builder.create_phys_const_param("DID", Some("61840"), did_dop, 1, 0);
        db_builder.create_request(Some(vec![sid_param, did_param]), None)
    };

    // Positive response: SID + DID (phys const) + data (value)
    let pos_response = {
        let sid_param = create_sid_param!(db_builder, "sid", sid);
        let did_param = db_builder.create_phys_const_param("DID", Some("61840"), did_dop, 1, 0);
        let data_param = if variable_tail {
            db_builder.create_value_param_with_semantic("data_param", "DATA", data_dop, 3)
        } else {
            db_builder.create_value_param("data_param", data_dop, 3, 0)
        };
        let mut params = vec![sid_param, did_param, data_param];
        if variable_tail {
            let coded_type = db_builder.create_diag_coded_type(
                None,
                DataType::ByteField,
                true,
                DiagCodedTypeVariant::LeadingLengthInfo(8),
            );
            let dop =
                db_builder.create_regular_normal_dop("variable_dop", coded_type, compu_identical);
            params.push(db_builder.create_value_param("variable_data", dop, 4, 0));
        }
        db_builder.create_response(ResponseType::Positive, Some(params), None)
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);

    let ecu_manager = new_ecu_manager(db);

    let dc = cda_interfaces::DiagComm {
        name: dc_name.to_owned(),
        type_: DiagCommType::Data,
        lookup_name: Some(dc_name.to_owned()),
        subfunction_id: None,
    };

    (ecu_manager, dc, sid)
}

/// Creates an `EcuManager` with a service that uses a `PhysConst` parameter
/// with a Structure DOP.
///
/// Service layout (request):
///   byte 0: SID (CODED-CONST)
///   byte 1-2: DID (PHYS-CONST, Normal DOP, u16)
///   byte 3+: DREC (PHYS-CONST, Structure DOP with sub-params)
///     sub-param1: u16 at byte 0
///     sub-param2: u8 at byte 2
#[allow(
    clippy::too_many_lines,
    reason = "Test data creation should be kept together for readability"
)]
pub(crate) fn create_ecu_manager_with_phys_const_structure_dop_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);

    // Create Normal DOP for the PhysConst DID parameter
    let did_dop = {
        let did_dop_specific_data = db_builder
            .create_normal_specific_dop_data(
                Some(compu_identical),
                Some(u16_diag_type),
                None,
                None,
                None,
                None,
            )
            .value_offset();
        db_builder.create_dop(
            *DopType::REGULAR,
            Some("did_dop"),
            None,
            *SpecificDOPData::NormalDOP,
            Some(did_dop_specific_data),
        )
    };

    // Create Structure DOP for the PhysConst DREC parameter
    let structure_dop = {
        // Sub-param DOPs
        let sub_param1_dop = {
            let specific_data = db_builder
                .create_normal_specific_dop_data(
                    Some(compu_identical),
                    Some(u16_diag_type),
                    None,
                    None,
                    None,
                    None,
                )
                .value_offset();
            db_builder.create_dop(
                *DopType::REGULAR,
                Some("sub_param1_dop"),
                None,
                *SpecificDOPData::NormalDOP,
                Some(specific_data),
            )
        };

        let sub_param2_dop = {
            let specific_data = db_builder
                .create_normal_specific_dop_data(
                    Some(compu_identical),
                    Some(u8_diag_type),
                    None,
                    None,
                    None,
                    None,
                )
                .value_offset();
            db_builder.create_dop(
                *DopType::REGULAR,
                Some("sub_param2_dop"),
                None,
                *SpecificDOPData::NormalDOP,
                Some(specific_data),
            )
        };

        // Create structure params
        let sub_param1 = db_builder.create_value_param("sub_param1", sub_param1_dop, 0, 0);
        let sub_param2 = db_builder.create_value_param("sub_param2", sub_param2_dop, 2, 0);

        let structure = db_builder.create_structure(
            Some(vec![sub_param1, sub_param2]),
            Some(3), // byte_size: 2 bytes (u16) + 1 byte (u8) = 3 bytes
            true,
        );

        db_builder.create_structure_dop("structure_dop", structure)
    };

    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let sid_request = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let sid_response =
        service_ids::WRITE_DATA_BY_IDENTIFIER + cda_interfaces::UDS_ID_RESPONSE_BITMASK;
    let dc_name = "TestPhysConstStructureService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    // Request: SID (coded const) + DID (phys const, normal) + DREC (phys const, structure)
    let request = {
        let sid_param = create_sid_param!(db_builder, "sid", sid_request);
        let did_param = db_builder.create_phys_const_param("DID", Some("61840"), did_dop, 1, 0);
        let drec_param = db_builder.create_phys_const_param("DREC", None, structure_dop, 3, 0);
        db_builder.create_request(Some(vec![sid_param, did_param, drec_param]), None)
    };

    // Positive response: SID + DID (phys const) + DREC (phys const, structure)
    let pos_response = {
        let sid_param = create_sid_param!(db_builder, "sid", sid_response);
        let did_param = db_builder.create_phys_const_param("DID", Some("61840"), did_dop, 1, 0);
        let drec_param = db_builder.create_phys_const_param("DREC", None, structure_dop, 3, 0);
        db_builder.create_response(
            ResponseType::Positive,
            Some(vec![sid_param, did_param, drec_param]),
            None,
        )
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);

    let ecu_manager = new_ecu_manager(db);

    let dc = cda_interfaces::DiagComm {
        name: dc_name.to_owned(),
        type_: DiagCommType::Configurations,
        lookup_name: Some(dc_name.to_owned()),
        subfunction_id: None,
    };

    (ecu_manager, dc, sid_response)
}

/// Create an [`EcuManager`] with a single service whose request contains:
///   byte 0: SID (CODED-CONST, 0x22 = `ReadDataByIdentifier`)
///   byte 1: MODE (VALUE param, Normal DOP with `TextTable` compu method,
///            `physical_default_value` = "ACTIVE", coded value = 1, u8)
///
/// This exercises the path in `map_param_value_to_uds` where
/// `physical_default_value` is a non-numeric string that must be resolved
/// through the `TextTable` compu method (not parsed as a number).
pub(crate) fn create_ecu_manager_with_value_default_text_table_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);

    // Create a TextTable compu method: "ACTIVE" -> 1, "INACTIVE" -> 0
    let compu_text_table = db_builder.create_text_table_compu_method(&[
        (
            "INACTIVE",
            0,
            datatypes::IntervalType::Closed,
            datatypes::IntervalType::Closed,
        ),
        (
            "ACTIVE",
            1,
            datatypes::IntervalType::Closed,
            datatypes::IntervalType::Closed,
        ),
    ]);

    // Create Normal DOP with the TextTable compu method
    let mode_dop = db_builder.create_regular_normal_dop("mode_dop", u8_diag_type, compu_text_table);

    let sid = service_ids::READ_DATA_BY_IDENTIFIER;
    let dc_name = "TestValueDefaultTextTableService";
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    // Request: SID (coded const) + MODE (VALUE param with physical_default_value "ACTIVE")
    let request = {
        let sid_param = create_sid_param!(db_builder, "sid", sid);
        let mode_param =
            db_builder.create_value_param_with_default("MODE", mode_dop, 1, 0, Some("ACTIVE"));
        db_builder.create_request(Some(vec![sid_param, mode_param]), None)
    };

    let pos_response = {
        let sid_param = create_sid_param!(db_builder, "pos_sid", (sid + UDS_ID_RESPONSE_BITMASK));
        db_builder.create_response(ResponseType::Positive, Some(vec![sid_param]), None)
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);

    let ecu_manager = new_ecu_manager(db);

    let dc = cda_interfaces::DiagComm {
        name: dc_name.to_owned(),
        type_: DiagCommType::Data,
        lookup_name: Some(dc_name.to_owned()),
        subfunction_id: None,
    };

    (ecu_manager, dc, sid)
}

/// Creates an `EcuManager` with a read service whose response parameters cover
/// the JSON types and defaults of the schema generation:
///
/// * `scaled`: `A_UINT32` coded, LINEAR compu method, `A_FLOAT64` physical type
/// * `identical`: `A_UINT32` coded, IDENTICAL compu method, default `"5"`
/// * `identical_float_phys`: like `identical` without default, `A_FLOAT64` physical type
/// * `state`: TEXTTABLE compu method without default
pub(crate) fn create_ecu_manager_with_physical_type_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let compu_linear = db_builder.create_compu_method(datatypes::CompuCategory::Linear, None, None);
    let compu_text_table = db_builder.create_text_table_compu_method(&[(
        "ON",
        1,
        datatypes::IntervalType::Closed,
        datatypes::IntervalType::Closed,
    )]);

    let mut float_dop = |name, compu_method| {
        let physical_type = db_builder.create_physical_type(DataType::Float64);
        let specific_data = db_builder
            .create_normal_specific_dop_data(
                Some(compu_method),
                Some(u16_diag_type),
                Some(physical_type),
                None,
                None,
                None,
            )
            .value_offset();
        db_builder.create_dop(
            *DopType::REGULAR,
            Some(name),
            None,
            *SpecificDOPData::NormalDOP,
            Some(specific_data),
        )
    };
    let scaled_dop = float_dop("scaled_dop", compu_linear);
    let identical_float_dop = float_dop("identical_float_dop", compu_identical);
    let identical_dop =
        db_builder.create_regular_normal_dop("identical_dop", u16_diag_type, compu_identical);
    let state_dop =
        db_builder.create_regular_normal_dop("state_dop", u16_diag_type, compu_text_table);

    let sid = service_ids::READ_DATA_BY_IDENTIFIER;
    let dc_name = "TestPhysicalTypeService";
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = create_sid_param!(db_builder, "sid", sid);
        db_builder.create_request(Some(vec![sid_param]), None)
    };
    let pos_response = {
        let sid_param = create_sid_param!(db_builder, "pos_sid", (sid + UDS_ID_RESPONSE_BITMASK));
        let scaled = db_builder.create_value_param("scaled", scaled_dop, 1, 0);
        let identical =
            db_builder.create_value_param_with_default("identical", identical_dop, 3, 0, Some("5"));
        let identical_float =
            db_builder.create_value_param("identical_float_phys", identical_float_dop, 5, 0);
        let state = db_builder.create_value_param("state", state_dop, 7, 0);
        db_builder.create_response(
            ResponseType::Positive,
            Some(vec![sid_param, scaled, identical, identical_float, state]),
            None,
        )
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);

    let dc = cda_interfaces::DiagComm {
        name: dc_name.to_owned(),
        type_: DiagCommType::Data,
        lookup_name: Some(dc_name.to_owned()),
        subfunction_id: None,
    };
    (new_ecu_manager(db), dc)
}

/// Helper function to create an ECU manager with services that have state transition refs.
///
/// `security_transition` controls which security transition the service
/// references, which affects whether the default state ends up in the
/// allowed set.
pub(crate) fn create_ecu_manager_with_state_transitions(
    security_transition: ServiceSecurityTransition,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let cp_ref = db_builder.create_com_param_ref(None, None, None, Some(protocol), None);

    // Create security states
    let locked_state = db_builder.create_state("LockedSecurity", None);
    let extended_state = db_builder.create_state("ExtendedSecurity", None);
    let programming_state = db_builder.create_state("ProgrammingSecurity", None);

    // Create session states
    let default_session_state = db_builder.create_state("DefaultSession", None);
    let extended_session_state = db_builder.create_state("ExtendedSession", None);
    let programming_session_state = db_builder.create_state("ProgrammingSession", None);

    // Create state transitions for session
    let default_to_extended_session = db_builder.create_state_transition(
        "DefaultToExtended",
        Some("DefaultSession"),
        Some("ExtendedSession"),
    );
    let extended_to_programming_session = db_builder.create_state_transition(
        "ExtendedToProgramming",
        Some("ExtendedSession"),
        Some("ProgrammingSession"),
    );

    // Create state transitions for security
    let locked_to_extended_transition = db_builder.create_state_transition(
        "LockedToExtended",
        Some("LockedSecurity"),
        Some("ExtendedSecurity"),
    );

    let extended_to_programming_transition = db_builder.create_state_transition(
        "ExtendedToProgramming",
        Some("ExtendedSecurity"),
        Some("ProgrammingSecurity"),
    );

    let semantics = Semantics::default();
    // Create state chart for security
    let security_state_chart = db_builder.create_state_chart(
        "SecurityAccess",
        Some(&semantics.security),
        Some(vec![
            locked_to_extended_transition,
            extended_to_programming_transition,
        ]),
        Some("LockedSecurity"),
        Some(vec![locked_state, extended_state, programming_state]),
    );

    // Create state chart for session
    let session_state_chart = db_builder.create_state_chart(
        "Session",
        Some(&semantics.session),
        Some(vec![
            default_to_extended_session,
            extended_to_programming_session,
        ]),
        Some("DefaultSession"),
        Some(vec![
            default_session_state,
            extended_session_state,
            programming_session_state,
        ]),
    );

    // Choose which security transition the service references
    let service_security_transition = match security_transition {
        ServiceSecurityTransition::LockedToExtended => locked_to_extended_transition,
        ServiceSecurityTransition::ExtendedToProgramming => extended_to_programming_transition,
    };

    // Create state transition refs for the service
    let state_transition_ref = db_builder.create_state_transition_ref(service_security_transition);
    let session_transition_ref =
        db_builder.create_state_transition_ref(default_to_extended_session);

    // Create precondition state ref - service requires Programming
    let precondition_ref = db_builder.create_pre_condition_state_ref(programming_state);

    // Create a service with state transition refs
    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestServiceWithStateTransitions";

    let diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: dc_name,
        pre_condition_state_refs: Some(vec![precondition_ref]),
        state_transition_refs: Some(vec![session_transition_ref, state_transition_ref]),
        protocols: Some(vec![protocol]),
        ..Default::default()
    });

    let request = create_sid_only_request!(db_builder, sid);
    let diag_service = new_diag_service!(db_builder, diag_comm, request, vec![], vec![]);

    let diag_layer = db_builder.create_diag_layer(DiagLayerParams {
        short_name: "TestVariantDiagLayer",
        com_param_refs: Some(vec![cp_ref]),
        diag_services: Some(vec![diag_service]),
        state_charts: Some(vec![session_state_chart, security_state_chart]),
        ..Default::default()
    });

    let variant = db_builder.create_variant(diag_layer, true, None, None);
    let db = db_builder.finish(EcuDataParams {
        revision: "revision_1",
        version: "1.0.0",
        variants: Some(vec![variant]),
        ..Default::default()
    });

    let dc = cda_interfaces::DiagComm {
        name: dc_name.to_owned(),
        type_: DiagCommType::Configurations,
        lookup_name: Some(dc_name.to_owned()),
        subfunction_id: None,
    };
    (new_ecu_manager(db), dc)
}

/// Build an ECU manager with two services that share the same SID but are
/// distinguished by the coded-constant bytes following the SID (as described
/// by `extra_params`). The second service additionally requires a
/// `ProgrammingSecurity` precondition, which a freshly created ECU manager
/// (default `LockedSecurity`/`DefaultSession`) does not satisfy.
///
/// `extra_params` describes the layout of the coded-constant parameters that
/// follow the SID (shared by both services): `(name, byte_position,
/// bit_length)`. `unrestricted_values` / `programming_only_values` provide the
/// per-service values for each of those parameters, in the same order.
///
/// This is used to verify that service lookups which only match the SID byte
/// of a raw UDS payload are NOT sufficient to identify the correct service -
/// the bytes following the SID must also be compared, otherwise an arbitrary
/// same-SID service could be selected, resulting in the wrong service being
/// used for the access/precondition check.
fn create_ecu_manager_with_two_same_sid_services<S: SecurityPlugin>(
    sid: u8,
    extra_params: &[(&str, u32, u32)],
    unrestricted_name: &str,
    unrestricted_values: &[u32],
    programming_only_name: &str,
    programming_only_values: &[u32],
) -> crate::diag_kernel::ecumanager::EcuManager<S> {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let cp_ref = db_builder.create_com_param_ref(None, None, None, Some(protocol), None);

    // Security states - a freshly created ECU manager defaults to LockedSecurity.
    let locked_state = db_builder.create_state("LockedSecurity", None);
    let programming_state = db_builder.create_state("ProgrammingSecurity", None);
    let locked_to_programming_transition = db_builder.create_state_transition(
        "LockedToProgramming",
        Some("LockedSecurity"),
        Some("ProgrammingSecurity"),
    );

    // Session states - a freshly created ECU manager defaults to DefaultSession.
    let default_session_state = db_builder.create_state("DefaultSession", None);

    let semantics = Semantics::default();
    let security_state_chart = db_builder.create_state_chart(
        "SecurityAccess",
        Some(&semantics.security),
        Some(vec![locked_to_programming_transition]),
        Some("LockedSecurity"),
        Some(vec![locked_state, programming_state]),
    );
    let session_state_chart = db_builder.create_state_chart(
        "Session",
        Some(&semantics.session),
        None,
        Some("DefaultSession"),
        Some(vec![default_session_state]),
    );

    // Builds a request consisting of the SID followed by `extra_params`'
    // coded-constant parameters, using the given per-parameter `values`.
    macro_rules! build_request {
        ($values:expr) => {{
            let mut params = vec![create_sid_param!(db_builder, sid)];
            for ((name, byte_pos, bit_length), value) in extra_params.iter().zip($values) {
                params.push(db_builder.create_coded_const_param(
                    name,
                    &value.to_string(),
                    *byte_pos,
                    0,
                    *bit_length,
                    DataType::UInt32,
                ));
            }
            db_builder.create_request(Some(params), None)
        }};
    }

    // Service 1: unrestricted
    let unrestricted_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: unrestricted_name,
        diag_class_type: DiagClassType::START_COMM,
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let unrestricted_request = build_request!(unrestricted_values);
    let unrestricted_service = new_diag_service!(
        db_builder,
        unrestricted_diag_comm,
        unrestricted_request,
        vec![],
        vec![]
    );

    // Service 2: requires ProgrammingSecurity
    let precondition_ref = db_builder.create_pre_condition_state_ref(programming_state);
    let programming_only_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: programming_only_name,
        diag_class_type: DiagClassType::START_COMM,
        protocols: Some(vec![protocol]),
        pre_condition_state_refs: Some(vec![precondition_ref]),
        ..Default::default()
    });
    let programming_only_request = build_request!(programming_only_values);
    let programming_only_service = new_diag_service!(
        db_builder,
        programming_only_diag_comm,
        programming_only_request,
        vec![],
        vec![]
    );

    let diag_layer = db_builder.create_diag_layer(DiagLayerParams {
        short_name: "TestVariantDiagLayer",
        com_param_refs: Some(vec![cp_ref]),
        diag_services: Some(vec![unrestricted_service, programming_only_service]),
        state_charts: Some(vec![session_state_chart, security_state_chart]),
        ..Default::default()
    });

    let variant = db_builder.create_variant(diag_layer, true, None, None);
    let db = db_builder.finish(EcuDataParams {
        revision: "revision_1",
        version: "1.0.0",
        variants: Some(vec![variant]),
        ..Default::default()
    });

    new_ecu_manager_with_plugin(db)
}

/// Build an ECU manager with two `WriteDataByIdentifier` (SID `0x2E`) services
/// that share the same SID but target different, distinct 2-byte DIDs:
/// - `WriteDid_Unrestricted` (DID `0xF190`): no precondition, always allowed.
/// - `WriteDid_ProgrammingOnly` (DID `0xF191`): requires `ProgrammingSecurity`
///   precondition state, which a freshly created ECU manager (default
///   `LockedSecurity`/`DefaultSession`) does not satisfy.
///
/// See [`create_ecu_manager_with_two_same_sid_services`] for the rationale.
///
/// Returns `(ecu_manager, unrestricted_did, unrestricted_name,
/// programming_only_did, programming_only_name)`.
pub(crate) fn create_ecu_manager_with_multiple_write_did_services() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    u16,
    String,
    u16,
    String,
) {
    const UNRESTRICTED_DID: u16 = 0xF190;
    const PROGRAMMING_ONLY_DID: u16 = 0xF191;
    const UNRESTRICTED_NAME: &str = "WriteDid_Unrestricted";
    const PROGRAMMING_ONLY_NAME: &str = "WriteDid_ProgrammingOnly";

    let ecu_manager = create_ecu_manager_with_two_same_sid_services(
        service_ids::WRITE_DATA_BY_IDENTIFIER,
        &[("DID", 1, 16)],
        UNRESTRICTED_NAME,
        &[u32::from(UNRESTRICTED_DID)],
        PROGRAMMING_ONLY_NAME,
        &[u32::from(PROGRAMMING_ONLY_DID)],
    );

    (
        ecu_manager,
        UNRESTRICTED_DID,
        UNRESTRICTED_NAME.to_owned(),
        PROGRAMMING_ONLY_DID,
        PROGRAMMING_ONLY_NAME.to_owned(),
    )
}

/// Build an ECU manager with two `RoutineControl` (SID `0x31`) services that
/// share the same SID and sub-function, but target different, distinct
/// 2-byte routine identifiers:
/// - `RoutineControl_Unrestricted` (routine ID `0x0A5C`): no precondition,
///   always allowed.
/// - `RoutineControl_ProgrammingOnly` (routine ID `0x0A5D`): requires
///   `ProgrammingSecurity` precondition state, which a freshly created ECU
///   manager (default `LockedSecurity`/`DefaultSession`) does not satisfy.
///
/// This mirrors [`create_ecu_manager_with_multiple_write_did_services`], but
/// for a service (`RoutineControl`) whose disambiguating bytes span a
/// sub-function byte *and* a routine identifier, rather than a DID
/// immediately following the SID. See
/// [`create_ecu_manager_with_two_same_sid_services`] for the rationale.
///
/// Returns `(ecu_manager, unrestricted_routine_id, unrestricted_name,
/// programming_only_routine_id, programming_only_name)`.
pub(crate) fn create_ecu_manager_with_multiple_routine_control_services() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    u16,
    String,
    u16,
    String,
) {
    const UNRESTRICTED_ROUTINE_ID: u16 = 0x0A5C;
    const PROGRAMMING_ONLY_ROUTINE_ID: u16 = 0x0A5D;
    const UNRESTRICTED_NAME: &str = "RoutineControl_Unrestricted";
    const PROGRAMMING_ONLY_NAME: &str = "RoutineControl_ProgrammingOnly";
    let subfunction = u32::from(subfunction_ids::routine::REQUEST_RESULTS);

    let ecu_manager = create_ecu_manager_with_two_same_sid_services(
        service_ids::ROUTINE_CONTROL,
        &[("RoutineControlType", 1, 8), ("RoutineIdentifier", 2, 16)],
        UNRESTRICTED_NAME,
        &[subfunction, u32::from(UNRESTRICTED_ROUTINE_ID)],
        PROGRAMMING_ONLY_NAME,
        &[subfunction, u32::from(PROGRAMMING_ONLY_ROUTINE_ID)],
    );

    (
        ecu_manager,
        UNRESTRICTED_ROUTINE_ID,
        UNRESTRICTED_NAME.to_owned(),
        PROGRAMMING_ONLY_ROUTINE_ID,
        PROGRAMMING_ONLY_NAME.to_owned(),
    )
}

/// Helper that builds an ECU manager whose variant has a service with a
/// `ProgrammingSecurity` precondition **and** a functional group containing
/// the same service. Returns `(ecu_manager, diag_comm, sid)`.
pub(crate) fn create_ecu_manager_with_preconditions_and_functional_group() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let cp_ref = db_builder.create_com_param_ref(None, None, None, Some(protocol), None);

    let locked_state = db_builder.create_state("LockedSecurity", None);
    let extended_state = db_builder.create_state("ExtendedSecurity", None);
    let programming_state = db_builder.create_state("ProgrammingSecurity", None);

    let default_session_state = db_builder.create_state("DefaultSession", None);
    let extended_session_state = db_builder.create_state("ExtendedSession", None);
    let programming_session_state = db_builder.create_state("ProgrammingSession", None);

    let locked_to_extended = db_builder.create_state_transition(
        "LockedToExtended",
        Some("LockedSecurity"),
        Some("ExtendedSecurity"),
    );
    let extended_to_programming = db_builder.create_state_transition(
        "ExtendedToProgramming",
        Some("ExtendedSecurity"),
        Some("ProgrammingSecurity"),
    );
    let default_to_extended_session = db_builder.create_state_transition(
        "DefaultToExtended",
        Some("DefaultSession"),
        Some("ExtendedSession"),
    );
    let extended_to_programming_session = db_builder.create_state_transition(
        "ExtendedToProgramming",
        Some("ExtendedSession"),
        Some("ProgrammingSession"),
    );

    let semantics = Semantics::default();
    let security_state_chart = db_builder.create_state_chart(
        "SecurityAccess",
        Some(&semantics.security),
        Some(vec![locked_to_extended, extended_to_programming]),
        Some("LockedSecurity"),
        Some(vec![locked_state, extended_state, programming_state]),
    );
    let session_state_chart = db_builder.create_state_chart(
        "Session",
        Some(&semantics.session),
        Some(vec![
            default_to_extended_session,
            extended_to_programming_session,
        ]),
        Some("DefaultSession"),
        Some(vec![
            default_session_state,
            extended_session_state,
            programming_session_state,
        ]),
    );

    let precondition_ref = db_builder.create_pre_condition_state_ref(programming_state);
    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestFGService";

    // Service for the functional group diag layer
    let fg_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: dc_name,
        pre_condition_state_refs: Some(vec![precondition_ref]),
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let fg_request = create_sid_only_request!(db_builder, sid);
    let fg_service = new_diag_service!(db_builder, fg_diag_comm, fg_request, vec![], vec![]);
    let fg_layer = db_builder.create_diag_layer(DiagLayerParams {
        short_name: "TestFunctionalGroup",
        diag_services: Some(vec![fg_service]),
        ..Default::default()
    });
    let functional_group = db_builder.create_functional_group(fg_layer, None);

    // Same service for the variant diag layer
    let variant_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: dc_name,
        pre_condition_state_refs: Some(vec![precondition_ref]),
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let variant_request = create_sid_only_request!(db_builder, sid);
    let variant_service = new_diag_service!(
        db_builder,
        variant_diag_comm,
        variant_request,
        vec![],
        vec![]
    );
    let variant_layer = db_builder.create_diag_layer(DiagLayerParams {
        short_name: TEST_DIAG_LAYER,
        com_param_refs: Some(vec![cp_ref]),
        diag_services: Some(vec![variant_service]),
        state_charts: Some(vec![session_state_chart, security_state_chart]),
        ..Default::default()
    });
    let variant = db_builder.create_variant(variant_layer, true, None, None);

    let db = db_builder.finish(EcuDataParams {
        ecu_name: "TestEcu",
        revision: "1",
        version: "1.0.0",
        variants: Some(vec![variant]),
        functional_groups: Some(vec![functional_group]),
        ..Default::default()
    });

    let dc = cda_interfaces::DiagComm {
        name: dc_name.to_owned(),
        type_: DiagCommType::Configurations,
        lookup_name: Some(dc_name.to_owned()),
        subfunction_id: None,
    };
    (new_ecu_manager(db), dc, sid)
}

pub(crate) fn create_ecu_manager_with_length_key_request_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical = db_builder.create_compu_method(CompuCategory::Identical, None, None);

    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let u16_diag_type = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);

    let length_key_dop =
        db_builder.create_regular_normal_dop("lk_dop", u8_diag_type, compu_identical);
    let value_dop = db_builder.create_regular_normal_dop("val_dop", u16_diag_type, compu_identical);

    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestLengthKeyReqService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let lk_param = db_builder.create_length_key_param("length_indicator", length_key_dop, 1, 0);
        let val_param = db_builder.create_value_param("value_param", value_dop, 2, 0);
        db_builder.create_request(Some(vec![sid_param, lk_param, val_param]), None)
    };

    let pos_response = {
        let sid_param = create_sid_param!(
            db_builder,
            "pos_sid",
            sid.saturating_add(UDS_ID_RESPONSE_BITMASK)
        );
        db_builder.create_response(ResponseType::Positive, Some(vec![sid_param]), None)
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Configurations),
        sid,
    )
}

pub(crate) fn create_ecu_manager_with_param_length_info_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    create_ecu_manager_with_param_length_info_service_ordered(true)
}

/// Like [`create_ecu_manager_with_param_length_info_service`]. With
/// `key_first == false` the positioned LENGTH-KEY (byte 1) is declared after
/// the variable field (byte 2) that references it (ISO 22901-1 §7.3.5.4).
pub(crate) fn create_ecu_manager_with_param_length_info_service_ordered(
    key_first: bool,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    const LEN_KEY: &str = "len_key";
    const VAR_DATA: &str = "var_data";

    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical = db_builder.create_compu_method(CompuCategory::Identical, None, None);

    let len_key_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let var_data_diag_type =
        db_builder.create_diag_coded_type_param_length_info(LEN_KEY, DataType::ByteField);

    let len_key_dop =
        db_builder.create_regular_normal_dop("len_key_dop", len_key_diag_type, compu_identical);
    let var_data_dop =
        db_builder.create_regular_normal_dop("var_data_dop", var_data_diag_type, compu_identical);

    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestParamLengthInfoService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let len_key_param = db_builder.create_length_key_param(LEN_KEY, len_key_dop, 1, 0);
        let var_data_param = db_builder.create_value_param(VAR_DATA, var_data_dop, 2, 0);
        let params = if key_first {
            vec![sid_param, len_key_param, var_data_param]
        } else {
            vec![sid_param, var_data_param, len_key_param]
        };
        db_builder.create_request(Some(params), None)
    };

    let pos_response = {
        let pos_sid_param = create_sid_param!(
            db_builder,
            "pos_sid",
            sid.saturating_add(UDS_ID_RESPONSE_BITMASK)
        );
        let len_key_param = db_builder.create_length_key_param(LEN_KEY, len_key_dop, 1, 0);
        let var_data_param = db_builder.create_value_param(VAR_DATA, var_data_dop, 2, 0);
        let params = if key_first {
            vec![pos_sid_param, len_key_param, var_data_param]
        } else {
            vec![pos_sid_param, var_data_param, len_key_param]
        };
        db_builder.create_response(ResponseType::Positive, Some(params), None)
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Configurations),
        sid,
    )
}

/// Service with a TABLE-KEY selecting the structure of a TABLE-STRUCT.
///
/// Positive response layout: byte 0 SID, byte 1 TABLE-STRUCT (row `row_a`
/// with key `5`: one u8 `val`), byte 2 TABLE-KEY (u8). With
/// `key_first == false` the positioned TABLE-KEY is declared after the
/// TABLE-STRUCT referencing it (ISO 22901-1:2008 §7.3.5.4).
pub(crate) fn create_ecu_manager_with_table_struct_service(
    key_first: bool,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical = db_builder.create_compu_method(CompuCategory::Identical, None, None);
    let u8_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let u8_dop = db_builder.create_regular_normal_dop("u8_dop", u8_type, compu_identical);

    let val_param = db_builder.create_value_param("val", u8_dop, 0, 0);
    let structure = db_builder.create_structure(Some(vec![val_param]), Some(1), true);
    let structure_dop = db_builder.create_structure_dop("row_a_struct", structure);

    let sid = service_ids::READ_DATA_BY_IDENTIFIER;
    let dc_name = "TestTableStructService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);
    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        db_builder.create_request(Some(vec![sid_param]), None)
    };
    let pos_response = {
        let pos_sid_param = create_sid_param!(
            db_builder,
            "pos_sid",
            sid.saturating_add(UDS_ID_RESPONSE_BITMASK)
        );
        let key_param = db_builder.create_table_key_param(
            "table_key",
            u8_dop,
            &[("row_a", "5", Some(structure_dop))],
            2,
        );
        let struct_param = db_builder.create_table_struct_param("table_struct", key_param, 1);
        let params = if key_first {
            vec![pos_sid_param, key_param, struct_param]
        } else {
            vec![pos_sid_param, struct_param, key_param]
        };
        db_builder.create_response(ResponseType::Positive, Some(params), None)
    };
    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Data),
        sid,
    )
}

// Models the pattern from ISO 22901-1 §7.4.8 (readMemoryByAddress):
// one parameter determines the length of the next, and the parameter
// that comes *after* the variable-length data has no BYTE-POSITION in
// the ODX because its position is unknown until runtime.
//
// Layout (request & positive response):
//   byte 0     : SID       (coded const, 8 bit)
//   byte 1     : len_key   (LENGTH-KEY param, u8)
//   byte 2     : var_data  (PARAM-LENGTH-INFO, `len_key` bytes)
//   byte 2 + N : suffix    (value param, u16 - BYTE-POSITION omitted)
pub(crate) fn create_ecu_manager_with_trailing_param_after_param_length_info_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    const LEN_KEY: &str = "len_key";
    const VAR_DATA: &str = "var_data";

    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical = db_builder.create_compu_method(CompuCategory::Identical, None, None);

    // diag coded types
    let u8_dct = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let u16_dct = db_builder.create_diag_coded_type_standard_length(16, DataType::UInt32);
    let var_dct = db_builder.create_diag_coded_type_param_length_info(LEN_KEY, DataType::ByteField);

    // DOPs
    let len_key_dop = db_builder.create_regular_normal_dop("len_key_dop", u8_dct, compu_identical);
    let var_data_dop =
        db_builder.create_regular_normal_dop("var_data_dop", var_dct, compu_identical);
    let suffix_dop = db_builder.create_regular_normal_dop("suffix_dop", u16_dct, compu_identical);

    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestTrailingParamAfterPLI";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let lk_param = db_builder.create_length_key_param(LEN_KEY, len_key_dop, 1, 0);
        let var_param = db_builder.create_value_param(VAR_DATA, var_data_dop, 2, 0);
        // Per spec: BYTE-POSITION omitted - position depends on runtime length of var_data
        let suffix_param = db_builder.create_value_param_no_byte_pos("suffix", suffix_dop);
        db_builder.create_request(
            Some(vec![sid_param, lk_param, var_param, suffix_param]),
            None,
        )
    };
    let pos_response = {
        let pos_sid_param = create_sid_param!(
            db_builder,
            "pos_sid",
            sid.saturating_add(UDS_ID_RESPONSE_BITMASK)
        );
        let lk_param = db_builder.create_length_key_param(LEN_KEY, len_key_dop, 1, 0);
        let var_param = db_builder.create_value_param(VAR_DATA, var_data_dop, 2, 0);
        let suffix_param = db_builder.create_value_param_no_byte_pos("suffix", suffix_dop);
        db_builder.create_response(
            ResponseType::Positive,
            Some(vec![pos_sid_param, lk_param, var_param, suffix_param]),
            None,
        )
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Configurations),
        sid,
    )
}

/// Creates an ECU manager with a UDS 0x29 01 like request:
/// - SID 0x29 @0, sub-function 0x01 @1, communication configuration 0x00 @2
/// - `cert`: byte field with 16 bit LEADING-LENGTH-INFO @3
/// - `trailer`: 16 bit CODED-CONST `trailer_value` without BYTE-POSITION
///
/// With `sid_without_byte_pos` the SID omits its BYTE-POSITION, as databases
/// commonly do for params at byte 0.
pub(crate) fn create_ecu_manager_with_trailing_coded_const_after_leading_length_service(
    trailer_value: &str,
    sid_without_byte_pos: bool,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let compu_identical = db_builder.create_compu_method(CompuCategory::Identical, None, None);

    let cert_dct = db_builder.create_diag_coded_type(
        None,
        DataType::ByteField,
        true,
        DiagCodedTypeVariant::LeadingLengthInfo(16),
    );
    let cert_dop = db_builder.create_regular_normal_dop("cert_dop", cert_dct, compu_identical);

    let sid = service_ids::AUTHENTICATION;
    let dc_name = "TestTrailingCodedConstAfterLeadingLength";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = if sid_without_byte_pos {
            db_builder.create_coded_const_param_no_byte_pos(
                "sid",
                &sid.to_string(),
                8,
                DataType::UInt32,
            )
        } else {
            create_sid_param!(db_builder, sid)
        };
        let sub_func =
            db_builder.create_coded_const_param("sub_func", "1", 1, 0, 8, DataType::UInt32);
        let comm_config =
            db_builder.create_coded_const_param("comm_config", "0", 2, 0, 8, DataType::UInt32);
        let cert_param = db_builder.create_value_param("cert", cert_dop, 3, 0);
        let trailer = db_builder.create_coded_const_param_no_byte_pos(
            "trailer",
            trailer_value,
            16,
            DataType::UInt32,
        );
        db_builder.create_request(
            Some(vec![sid_param, sub_func, comm_config, cert_param, trailer]),
            None,
        )
    };
    // Positive response: SID @0, sub-function 0x01 @1, `challenge` with 16 bit
    // LEADING-LENGTH-INFO @2, `trailer` CODED-CONST without BYTE-POSITION.
    let pos_response = {
        let pos_sid = sid.saturating_add(UDS_ID_RESPONSE_BITMASK);
        let sid_param = if sid_without_byte_pos {
            db_builder.create_coded_const_param_no_byte_pos(
                "pos_sid",
                &pos_sid.to_string(),
                8,
                DataType::UInt32,
            )
        } else {
            create_sid_param!(db_builder, "pos_sid", pos_sid)
        };
        let sub_func =
            db_builder.create_coded_const_param("sub_func", "1", 1, 0, 8, DataType::UInt32);
        let challenge = db_builder.create_value_param("challenge", cert_dop, 2, 0);
        let trailer = db_builder.create_coded_const_param_no_byte_pos(
            "trailer",
            trailer_value,
            16,
            DataType::UInt32,
        );
        db_builder.create_response(
            ResponseType::Positive,
            Some(vec![sid_param, sub_func, challenge, trailer]),
            None,
        )
    };

    // Negative response: 0x7F @0, SIDRQ_NR matching the request SID @1, NRC @2.
    let neg_response = {
        let u8_dct = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
        let nrc_dop = db_builder.create_regular_normal_dop("nrc_dop", u8_dct, compu_identical);
        let nack = db_builder.create_coded_const_param("SID_NR", "127", 0, 0, 8, DataType::UInt32);
        let sid_rq = db_builder.create_matching_request_param("SIDRQ_NR", 0, 1, 1);
        let nrc = db_builder.create_value_param("NRC", nrc_dop, 2, 0);
        db_builder.create_response(ResponseType::Negative, Some(vec![nack, sid_rq, nrc]), None)
    };

    let diag_service = new_diag_service!(
        db_builder,
        diag_comm,
        request,
        vec![pos_response],
        vec![neg_response]
    );
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Modes),
        sid,
    )
}

/// Creates an ECU manager whose database contains a routine control service with the
/// following request structure:
/// - SID: 0x31 (Routine Control)
/// - Sub-function: 0x03 (8-bit, at byte position 1)
/// - Routine ID: 0x0A5C (16-bit, at byte positions 2-3)
pub(crate) fn create_ecu_manager_with_routine_control_service()
-> crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData> {
    const SERVICE_ID: u8 = 0x31;
    const ROUTINE_ID: u16 = 0x0A5C;
    const SERVICE_NAME: &str = "Test";

    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);

    // Create the SID parameter
    let sid_param = db_builder.create_coded_const_param(
        "SID_RQ",
        &SERVICE_ID.to_string(),
        0,
        0,
        8,
        DataType::UInt32,
    );

    // Create the subfunction parameter
    let subfunction_param = db_builder.create_coded_const_param(
        "RoutineControlType",
        &subfunction_ids::routine::REQUEST_RESULTS.to_string(),
        1,
        0,
        8,
        DataType::UInt32,
    );

    // Create the routine ID parameter
    let routine_id_param = db_builder.create_coded_const_param(
        "RoutineIdentifier",
        &ROUTINE_ID.to_string(),
        2,
        0,
        16,
        DataType::UInt32,
    );

    // Create the request with all three parameters
    let request = db_builder.create_request(
        Some(vec![sid_param, subfunction_param, routine_id_param]),
        None,
    );

    // Create the DiagComm
    let diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: SERVICE_NAME,
        diag_class_type: DiagClassType::START_COMM,
        protocols: Some(vec![protocol]),
        ..Default::default()
    });

    // Create the DiagService
    let diag_service = new_diag_service!(db_builder, diag_comm, request, vec![], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    new_ecu_manager(db)
}

/// Creates an ECU manager whose database contains two `RoutineControl` (SID 0x31) `Start`
/// services whose short names collide under a `starts_with` prefix match, but not under an
/// exact match of the trimmed base name:
/// - `FluxCapacitor_Start` with routine identifier `0x0271`
/// - `FluxCapacitorOverdrive_Start` with routine identifier `0x0700`
///
/// Used to regression-test that `lookup_diag_service` resolves the routine by exact
/// (trimmed) name rather than by prefix, since `"FluxCapacitorOverdrive_Start"` starts with
/// `"FluxCapacitor"`.
pub(crate) fn create_ecu_manager_with_colliding_routine_control_services()
-> crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData> {
    const SERVICE_ID: u8 = 0x31;

    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);

    // Service 1: "FluxCapacitorOverdrive_Start" (RID 0x0700) - the colliding superstring,
    // built first so a naive `starts_with` match would encounter it before the intended
    // service below.
    let sid_param = db_builder.create_coded_const_param(
        "SID_RQ",
        &SERVICE_ID.to_string(),
        0,
        0,
        8,
        DataType::UInt32,
    );
    let subfunction_param = db_builder.create_coded_const_param(
        "RoutineControlType",
        &subfunction_ids::routine::START.to_string(),
        1,
        0,
        8,
        DataType::UInt32,
    );
    let routine_id_param = db_builder.create_coded_const_param(
        "RoutineIdentifier",
        &0x0700u16.to_string(),
        2,
        0,
        16,
        DataType::UInt32,
    );
    let request = db_builder.create_request(
        Some(vec![sid_param, subfunction_param, routine_id_param]),
        None,
    );
    let diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: "FluxCapacitorOverdrive_Start",
        diag_class_type: DiagClassType::START_COMM,
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let flux_capacitor_overdrive =
        new_diag_service!(db_builder, diag_comm, request, vec![], vec![]);

    // Service 2: "FluxCapacitor_Start" (RID 0x0271) - the intended target of a lookup for
    // base name "fluxcapacitor".
    let sid_param = db_builder.create_coded_const_param(
        "SID_RQ",
        &SERVICE_ID.to_string(),
        0,
        0,
        8,
        DataType::UInt32,
    );
    let subfunction_param = db_builder.create_coded_const_param(
        "RoutineControlType",
        &subfunction_ids::routine::START.to_string(),
        1,
        0,
        8,
        DataType::UInt32,
    );
    let routine_id_param = db_builder.create_coded_const_param(
        "RoutineIdentifier",
        &0x0271u16.to_string(),
        2,
        0,
        16,
        DataType::UInt32,
    );
    let request = db_builder.create_request(
        Some(vec![sid_param, subfunction_param, routine_id_param]),
        None,
    );
    let diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: "FluxCapacitor_Start",
        diag_class_type: DiagClassType::START_COMM,
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let flux_capacitor = new_diag_service!(db_builder, diag_comm, request, vec![], vec![]);

    let db = finish_db!(
        db_builder,
        protocol,
        vec![flux_capacitor_overdrive, flux_capacitor]
    );
    new_ecu_manager(db)
}

/// Build an ECU manager with two SID 0x27 (`SecurityAccess`) `RequestSeed` services,
/// one `SendKey` service, and a SECURITY state chart.
///
/// Services:
/// - `RequestSeed_level_01`: sub-function 0x01, 2 params (SID + `sub_func`)
/// - `RequestSeed_level_12`: sub-function 0x12 (18 dec), 2 params
/// - `SendKey_level_01`: sub-function 0x02, 3 params, carries LockedSecurity->ExtendedSecurity ref
///
/// Returns `(ecu_manager, request_seed_name_01, request_seed_name_12, send_key_name)`.
#[allow(
    clippy::too_many_lines,
    reason = "Splitting the create function would make it harder to read"
)] // Splitting the 'create' function up, makes it worse to read.
pub(crate) fn create_ecu_manager_with_security_access_services() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    String,
    String,
    String,
) {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let cp_ref = db_builder.create_com_param_ref(None, None, None, Some(protocol), None);
    let key_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::ByteField);
    let key_compu_method =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let key_dop = db_builder.create_regular_normal_dop("key_dop", key_diag_type, key_compu_method);

    let sid = service_ids::SECURITY_ACCESS;

    let request_seed_01_name = "RequestSeed_level_01";
    let request_seed_01_sid = db_builder.create_coded_const_param(
        SID_PARM_NAME,
        &sid.to_string(),
        0,
        0,
        8,
        DataType::UInt32,
    );
    let request_seed_01_sub_func =
        db_builder.create_coded_const_param("sub_func", "1", 1, 0, 8, DataType::UInt32);
    let request_seed_01_request = db_builder.create_request(
        Some(vec![request_seed_01_sid, request_seed_01_sub_func]),
        None,
    );
    let request_seed_01_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: request_seed_01_name,
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let request_seed_01_service = new_diag_service!(
        db_builder,
        request_seed_01_diag_comm,
        request_seed_01_request,
        vec![],
        vec![]
    );

    // Sub-function 0x12 (18 dec) - used to test the hex-string id fallback path.
    let request_seed_12_name = "RequestSeed_level_12";
    let request_seed_12_sid = db_builder.create_coded_const_param(
        SID_PARM_NAME,
        &sid.to_string(),
        0,
        0,
        8,
        DataType::UInt32,
    );
    let request_seed_12_sub_func =
        db_builder.create_coded_const_param("sub_func", "18", 1, 0, 8, DataType::UInt32);
    let request_seed_12_request = db_builder.create_request(
        Some(vec![request_seed_12_sid, request_seed_12_sub_func]),
        None,
    );
    let request_seed_12_response = {
        let response_sid = db_builder.create_coded_const_param(
            "pos_sid",
            &(sid + cda_interfaces::UDS_ID_RESPONSE_BITMASK).to_string(),
            0,
            0,
            8,
            DataType::UInt32,
        );
        let response_sub_func =
            db_builder.create_coded_const_param("sub_func", "18", 1, 0, 8, DataType::UInt32);
        let seed = db_builder.create_value_param_with_semantic("seed", "DATA", key_dop, 2);
        db_builder.create_response(
            ResponseType::Positive,
            Some(vec![response_sid, response_sub_func, seed]),
            None,
        )
    };
    let request_seed_12_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: request_seed_12_name,
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let request_seed_12_service = new_diag_service!(
        db_builder,
        request_seed_12_diag_comm,
        request_seed_12_request,
        vec![request_seed_12_response],
        vec![]
    );

    let locked_state = db_builder.create_state("LockedSecurity", None);
    let extended_state = db_builder.create_state("ExtendedSecurity", None);

    let locked_to_extended = db_builder.create_state_transition(
        "LockedToExtended",
        Some("LockedSecurity"),
        Some("ExtendedSecurity"),
    );

    let semantics = Semantics::default();
    let security_state_chart = db_builder.create_state_chart(
        "SecurityAccess",
        Some(&semantics.security),
        Some(vec![locked_to_extended]),
        Some("LockedSecurity"),
        Some(vec![locked_state, extended_state]),
    );

    let default_session_state = db_builder.create_state("DefaultSession", None);
    let session_state_chart = db_builder.create_state_chart(
        "Session",
        Some(&semantics.session),
        None,
        Some("DefaultSession"),
        Some(vec![default_session_state]),
    );

    let send_key_01_name = "SendKey_level_01";
    let send_key_01_sid = db_builder.create_coded_const_param(
        SID_PARM_NAME,
        &sid.to_string(),
        0,
        0,
        8,
        DataType::UInt32,
    );
    let send_key_01_sub_func =
        db_builder.create_coded_const_param("sub_func", "2", 1, 0, 8, DataType::UInt32);
    let send_key_01_key = db_builder.create_value_param_with_semantic("key", "DATA", key_dop, 2);
    let send_key_01_request = db_builder.create_request(
        Some(vec![send_key_01_sid, send_key_01_sub_func, send_key_01_key]),
        None,
    );
    let locked_to_extended_ref = db_builder.create_state_transition_ref(locked_to_extended);
    let send_key_01_diag_comm = db_builder.create_diag_comm(DiagCommParams {
        short_name: send_key_01_name,
        state_transition_refs: Some(vec![locked_to_extended_ref]),
        protocols: Some(vec![protocol]),
        ..Default::default()
    });
    let send_key_01_service = new_diag_service!(
        db_builder,
        send_key_01_diag_comm,
        send_key_01_request,
        vec![],
        vec![]
    );

    let diag_layer = db_builder.create_diag_layer(DiagLayerParams {
        short_name: TEST_DIAG_LAYER,
        com_param_refs: Some(vec![cp_ref]),
        diag_services: Some(vec![
            request_seed_01_service,
            request_seed_12_service,
            send_key_01_service,
        ]),
        state_charts: Some(vec![session_state_chart, security_state_chart]),
        ..Default::default()
    });
    let variant = db_builder.create_variant(diag_layer, true, None, None);
    let db = db_builder.finish(EcuDataParams {
        revision: "1",
        version: "1.0.0",
        variants: Some(vec![variant]),
        ..Default::default()
    });

    (
        new_ecu_manager(db),
        request_seed_01_name.to_owned(),
        request_seed_12_name.to_owned(),
        send_key_01_name.to_owned(),
    )
}

/// Creates an `EcuManager` with a service that uses a `PhysConst` parameter
/// whose value is a **text-table key** (e.g. `"ACTIVE"`) rather than a numeric literal.
///
/// Service layout (request):
///   byte 0: SID (CODED-CONST, 0x31 = `RoutineControl`)
///   byte 1: MODE (PHYS-CONST, Normal DOP with `TextTable` compu method,
///            `phys_constant_value` = "ACTIVE", coded value = 1, u8)
///
/// This exercises the path in `map_phys_const_param_to_uds` where
/// `phys_constant_value` is a non-numeric string that must be resolved
/// through the `TextTable` compu method (not parsed as a number).
pub(crate) fn create_ecu_manager_with_phys_const_text_table_service() -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
    u8,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);

    // Create a TextTable compu method: "ACTIVE" -> 1, "INACTIVE" -> 0
    let compu_text_table = db_builder.create_text_table_compu_method(&[
        (
            "INACTIVE",
            0,
            datatypes::IntervalType::Closed,
            datatypes::IntervalType::Closed,
        ),
        (
            "ACTIVE",
            1,
            datatypes::IntervalType::Closed,
            datatypes::IntervalType::Closed,
        ),
    ]);

    // Create Normal DOP with the TextTable compu method
    let mode_dop = db_builder.create_regular_normal_dop("mode_dop", u8_diag_type, compu_text_table);

    let sid = service_ids::READ_DATA_BY_IDENTIFIER;
    let dc_name = "TestPhysConstTextTableService";
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    // Request: SID (coded const) + MODE (phys const with text-table value "ACTIVE")
    let request = {
        let sid_param = create_sid_param!(db_builder, "sid", sid);
        let mode_param = db_builder.create_phys_const_param("MODE", Some("ACTIVE"), mode_dop, 1, 0);
        db_builder.create_request(Some(vec![sid_param, mode_param]), None)
    };

    let pos_response = {
        let sid_param = create_sid_param!(db_builder, "pos_sid", (sid + UDS_ID_RESPONSE_BITMASK));
        db_builder.create_response(ResponseType::Positive, Some(vec![sid_param]), None)
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);

    let db = finish_db!(db_builder, protocol, vec![diag_service]);

    let ecu_manager = new_ecu_manager(db);

    let dc = cda_interfaces::DiagComm {
        name: dc_name.to_owned(),
        type_: DiagCommType::Data,
        lookup_name: Some(dc_name.to_owned()),
        subfunction_id: None,
    };

    (ecu_manager, dc, sid)
}

/// Build an ECU manager with a single `WriteDataByIdentifier` DID service and a
/// caller-chosen security plugin type `S`. Used to exercise raw requests that
/// have no matching MDD service.
pub(crate) fn create_ecu_manager_with_write_did_services_and_plugin<S: SecurityPlugin>()
-> crate::diag_kernel::ecumanager::EcuManager<S> {
    create_ecu_manager_with_two_same_sid_services(
        service_ids::WRITE_DATA_BY_IDENTIFIER,
        &[("DID", 1, 16)],
        "WriteDid_A",
        &[0xF190],
        "WriteDid_B",
        &[0xF191],
    )
}

/// DOP classes that ISO 22901-1 does not allow inside a REQUEST.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ForbiddenRequestDop {
    StaticField,
    DynamicLengthField,
    EnvDataDesc,
    EnvData,
    EndOfPduWithEnvDataDesc,
}

/// Creates an ECU manager with a `WriteDataByIdentifier` service whose request contains
/// a VALUE parameter `forbidden` referencing a DOP of the given class, which ODX does
/// not allow inside a REQUEST.
///
/// With `nested`, the parameter is placed inside a STRUCTURE referenced by the
/// request parameter `outer` instead of directly in the request.
pub(crate) fn create_ecu_manager_with_forbidden_request_dop(
    kind: ForbiddenRequestDop,
    nested: bool,
) -> (
    crate::diag_kernel::ecumanager::EcuManager<DefaultSecurityPluginData>,
    cda_interfaces::DiagComm,
) {
    let mut db_builder = EcuDataBuilder::new();
    let u8_diag_type = db_builder.create_diag_coded_type_standard_length(8, DataType::UInt32);
    let default_protocol = Protocol::default();
    let protocol = db_builder.create_protocol(default_protocol.str(), None, None, None);
    let compu_identical =
        db_builder.create_compu_method(datatypes::CompuCategory::Identical, None, None);
    let u8_dop = db_builder.create_regular_normal_dop("u8_dop", u8_diag_type, compu_identical);

    let item_param = db_builder.create_value_param("val", u8_dop, 0, 0);
    let item_structure = db_builder.create_structure(Some(vec![item_param]), Some(1), true);
    let env_data_param = db_builder.create_value_param("val", u8_dop, 0, 0);
    let env_data = db_builder.create_env_data_dop(&[1], &[env_data_param]);

    let forbidden_dop = match kind {
        ForbiddenRequestDop::StaticField => {
            db_builder.create_static_field_dop(2, 1, item_structure)
        }
        ForbiddenRequestDop::DynamicLengthField => {
            let specific_data = db_builder
                .create_dynamic_length_specific_dop_data(1, 0, 0, u8_dop, Some(item_structure))
                .value_offset();
            db_builder.create_dop(
                *DopType::REGULAR,
                Some("dlf_dop"),
                None,
                *SpecificDOPData::DynamicLengthField,
                Some(specific_data),
            )
        }
        ForbiddenRequestDop::EnvDataDesc => {
            db_builder.create_env_data_desc_dop("env_data_desc", "selector", &[env_data])
        }
        ForbiddenRequestDop::EnvData => env_data,
        ForbiddenRequestDop::EndOfPduWithEnvDataDesc => {
            let env_data_desc =
                db_builder.create_env_data_desc_dop("env_data_desc", "selector", &[env_data]);
            db_builder.create_end_of_pdu_field_env_data_desc_dop(0, None, env_data_desc)
        }
    };

    let sid = service_ids::WRITE_DATA_BY_IDENTIFIER;
    let dc_name = "TestForbiddenRequestDopService";
    let diag_comm = new_diag_comm!(db_builder, dc_name, protocol);

    let request = {
        let sid_param = create_sid_param!(db_builder, sid);
        let forbidden_param = if nested {
            let inner = db_builder.create_value_param("forbidden", forbidden_dop, 0, 0);
            let structure = db_builder.create_structure(Some(vec![inner]), None, true);
            let structure_dop = db_builder.create_structure_dop("outer_dop", structure);
            db_builder.create_value_param("outer", structure_dop, 1, 0)
        } else {
            db_builder.create_value_param("forbidden", forbidden_dop, 1, 0)
        };
        db_builder.create_request(Some(vec![sid_param, forbidden_param]), None)
    };
    let pos_response = {
        let sid_param = create_sid_param!(db_builder, "test_service_pos_sid", sid);
        db_builder.create_response(ResponseType::Positive, Some(vec![sid_param]), None)
    };

    let diag_service =
        new_diag_service!(db_builder, diag_comm, request, vec![pos_response], vec![]);
    let db = finish_db!(db_builder, protocol, vec![diag_service]);
    (
        new_ecu_manager(db),
        cda_interfaces::DiagComm::new(dc_name, DiagCommType::Configurations),
    )
}

/// Creates an ECU manager for offline tests (no variant selected).
///
/// - `BaseVariant` (base): `ReadUnrestricted` (no audience), `ReadSupplierOnly`
///   (supplier, enabled additional audience `Workshop`) and the routine
///   `RoutineControl_DevOnly` (development).
/// - `SpecificVariant`: `ReadUnrestricted` and `ReadSpecific` (no audience).
pub(crate) fn create_ecu_manager_for_offline() -> EcuManager<DefaultSecurityPluginData> {
    let mut db_builder = EcuDataBuilder::new();
    let protocol_name = Protocol::default().to_string();
    let protocol = db_builder.create_protocol(&protocol_name, None, None, None);
    let cp_ref = db_builder.create_com_param_ref(None, None, None, Some(protocol), None);

    macro_rules! service {
        ($name:expr, $audience:expr, $params:expr) => {{
            let diag_comm = db_builder.create_diag_comm(DiagCommParams {
                short_name: $name,
                protocols: Some(vec![protocol]),
                audience: $audience,
                ..Default::default()
            });
            let request = db_builder.create_request(Some($params), None);
            new_diag_service!(db_builder, diag_comm, request, vec![], vec![])
        }};
    }
    macro_rules! read_service {
        ($name:expr, $did:expr, $audience:expr) => {{
            let params = vec![
                create_sid_param!(db_builder, service_ids::READ_DATA_BY_IDENTIFIER),
                db_builder.create_coded_const_param(
                    "DID",
                    &$did.to_string(),
                    1,
                    0,
                    16,
                    DataType::UInt32,
                ),
            ];
            service!($name, $audience, params)
        }};
    }

    let workshop = db_builder.create_additional_audience("Workshop", None);
    let supplier_audience = db_builder.create_audience(
        [true, false, false, false, false],
        Some(vec![workshop]),
        None,
    );
    let dev_audience = db_builder.create_audience([false, true, false, false, false], None, None);

    let unrestricted = read_service!("ReadUnrestricted", 0x0100u32, None);
    let supplier_only = read_service!("ReadSupplierOnly", 0x0101u32, Some(supplier_audience));
    let specific = read_service!("ReadSpecific", 0x0102u32, None);
    let routine_params = vec![
        create_sid_param!(db_builder, service_ids::ROUTINE_CONTROL),
        db_builder.create_coded_const_param(
            "RoutineControlType",
            &subfunction_ids::routine::START.to_string(),
            1,
            0,
            8,
            DataType::UInt32,
        ),
        db_builder.create_coded_const_param(
            "RoutineIdentifier",
            "4096",
            2,
            0,
            16,
            DataType::UInt32,
        ),
    ];
    let dev_routine = service!("RoutineControl_DevOnly", Some(dev_audience), routine_params);

    let base_layer = db_builder.create_diag_layer(DiagLayerParams {
        short_name: "BaseVariant",
        com_param_refs: Some(vec![cp_ref]),
        diag_services: Some(vec![unrestricted, supplier_only, dev_routine]),
        ..Default::default()
    });
    let base_variant = db_builder.create_variant(base_layer, true, None, None);
    let specific_layer = db_builder.create_diag_layer(DiagLayerParams {
        short_name: "SpecificVariant",
        com_param_refs: Some(vec![cp_ref]),
        diag_services: Some(vec![unrestricted, specific]),
        ..Default::default()
    });
    let specific_variant = db_builder.create_variant(specific_layer, false, None, None);

    let db = db_builder.finish(EcuDataParams {
        ecu_name: "OfflineEcu",
        revision: "revision_1",
        version: "1.0.0",
        variants: Some(vec![base_variant, specific_variant]),
        ..Default::default()
    });
    new_ecu_manager_no_base_fallback(db)
}
