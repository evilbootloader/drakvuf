incdir = include_directories('../..')

libdrakvuf = static_library('drakvuf',
    'drakvuf.c',
    'vmi.c',
    'helper.c',
    'json-profile.c',
    'json-util.c',
    'linux-exports.c',
    'linux-processes.c',
    'linux.c',
    'os.c',
    'trap_stats.c',
    'win-exports.c',
    'win-files.c',
    'win-handles.c',
    'win-processes.c',
    'win-registry.c',
    'win.c',

    include_directories : incdir,
    dependencies : [glib, libvmi, jsonc],
    link_with : xen_helper,
    link_args : hardened_link_args
)

if check.found()
    libdrakvuf_check = executable('libdrakvuf_check',
        sources : 'check.c',
        include_directories : incdir,
        dependencies : [glib, libvmi, jsonc, check],
        link_with : libdrakvuf,
        install : false
    )
    test('libdrakvuf_check', libdrakvuf_check, timeout : 120)
endif
