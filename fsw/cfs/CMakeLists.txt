cmake_minimum_required(VERSION 2.6.4)
project(CFS_SPACECOP_NG_APP C)

# SpaceCOP-NG improved detection core.
#
# Two ways to build:
#
# (A) In-place augmentation of the baseline app (recommended):
#     Copy src/scng_*.{c,h} into the baseline spacecop app's src/ and
#     table/scng_*_table.c into its table/. The baseline CMakeLists already
#     globs those directories with aux_source_directory(), so the NG files are
#     picked up automatically. Then add the SCNG_Init() call + observer task to
#     spacecop_app.c as shown in README.md "Integration".
#
# (B) Standalone app (this file): builds the NG core as its own cFE app for
#     unit/integration testing. It still expects the cFE/OSAL headers from a
#     NOS3 / cFS build tree on the include path.

include_directories(platform_inc)
include_directories(src)

aux_source_directory(src   APP_SRC_FILES)
aux_source_directory(table APP_TABLE_FILES)

# The two policy tables (envelope + invariants) are plain consts in the
# demonstrator; if converted to CFE_TBL_FILEDEF they register here instead.
add_cfe_app(spacecop_ng ${APP_SRC_FILES})

# Link cFE TIME if present (matches baseline pattern).
foreach(EXT_APP time)
  list(FIND TGTSYS_${SYSVAR}_APPS ${EXT_APP} HAVE_APP)
  if(HAVE_APP GREATER_EQUAL 0)
    target_link_libraries(spacecop_ng PRIVATE ${EXT_APP})
    string(TOUPPER "HAVE_${EXT_APP}" APP_MACRO)
    target_compile_definitions(spacecop_ng PRIVATE ${APP_MACRO})
  endif()
endforeach()
