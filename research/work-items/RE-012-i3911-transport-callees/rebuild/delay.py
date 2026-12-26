"""Compile the delay report of the lock profiles with the array form of its table, as packet writer-drain/unified does.

  delay.py ROOT   ROOT/research and ROOT/src are links to the repository; everything is written below ROOT/work

Only the build split-unified-a and the one it starts from; the other variants and the tests of that packet are left out.
"""
import os
import runpy
import sys

os.chdir(sys.argv[1])
unified = runpy.run_path('research/work-items/RE-012-i3911-writer-drain/unified/build.py')
seconds = unified['seconds']
integer = seconds['integer']
join, stamp, lazy = integer['join'], integer['stamp'], integer['lazy']
join['SEQ']['libraries']()
join['build']('split-file-a', stamp['WORK'], stamp['split'], units=7, stream_variant=lazy['access'], driver_variant=lazy['buffers'])
integer['build']('split-unified-a', 7, unified['roots'], seconds['single_unit']())
