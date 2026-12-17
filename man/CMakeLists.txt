cmake_minimum_required(VERSION 3.16...3.31)
project(man LANGUAGES CXX C)
set(PACKAGE_AUTHOR "Ake Hedman,  contributors,, the VSCP Project")

# --- System Libraries ---
include(GNUInstallDirs)

set(PANDOCCOMMAND_FOUND 0)
find_program(PANDOCCOMMAND_PATH
  NAMES pandoc
  DOC "Path to Pandoc processor. Used to generate man pages from Markdown."
)

if(NOT EXISTS ${PANDOCCOMMAND_PATH})
  message(WARNING "Pandoc processor not found, man pages will not be generated. Install pandoc or use the CMAKE_PROGRAM_PATH variable.")
else()
  set(PANDOCCOMMAND_FOUND 1)
endif()

if (NOT ${PANDOCCOMMAND_FOUND})
    message("* * * PanDoc was not found * * *")
endif()

# man pages: <name>.<section>.md -> <name>.<section>
set(VSCPD_MAN_PAGES vscpd.8 vscp-mkpasswd.1)

if (${PANDOCCOMMAND_FOUND})
  set(_man_outputs)
  foreach(_page ${VSCPD_MAN_PAGES})
    string(REGEX MATCH "[0-9]$" _section "${_page}")
    add_custom_command(
      OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/${_page}
      DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/${_page}.md
      WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
      COMMAND pandoc -s -t man ${CMAKE_CURRENT_SOURCE_DIR}/${_page}.md -o ${CMAKE_CURRENT_BINARY_DIR}/${_page}
    )
    list(APPEND _man_outputs ${CMAKE_CURRENT_BINARY_DIR}/${_page})
    install(
      FILES ${CMAKE_CURRENT_BINARY_DIR}/${_page}
      DESTINATION ${CMAKE_INSTALL_MANDIR}/man${_section}
    )
  endforeach()

  add_custom_target(man ALL DEPENDS ${_man_outputs})
endif()
