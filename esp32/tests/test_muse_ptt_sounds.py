"""Run the production cue renderer against speaker/microphone fakes."""
import subprocess
import tempfile
import unittest
from pathlib import Path
from test_muse_audio_read_mic import _function

MUSE = Path(__file__).resolve().parents[1] / 'components/muse'

class PTTSounds(unittest.TestCase):
    def test_waveforms_mute_and_continuous_capture(self):
        code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "muse_ptt_samples.h"
#define ESP_OK 0
#define MUSE_AUDIO_CHUNK 320
typedef int esp_err_t;
typedef enum {MUSE_PTT_RECORD_START, MUSE_PTT_REPLY_START, MUSE_PTT_END} muse_ptt_cue_t;
static bool speaker_on=true, quiet=false, fail=false;
static int cue_volume=100, expected_volume=100;
static int volume=30, ends, reads, writes;
static size_t count;
static const int16_t *expected;
static int muse_settings_ptt_volume(void) { return cue_volume; }
static bool muse_settings_speaker_on(void) { return speaker_on; }
static bool muse_motion_quiet(void) { return quiet; }
static int muse_settings_volume(void) { return volume; }
static bool still_active(void) { return writes < 2; }
static int muse_audio_write(const int16_t *pcm, size_t n) {
    assert(n<=320); writes++;
    for(size_t i=0;i<n;i++) assert(pcm[i]==(int32_t)expected[count+i]*expected_volume/100);
    count+=n; return fail ? -1 : 0;
}
static void muse_audio_write_end(void) { ends++; }
'''
        code += '\n'.join(_function((MUSE / 'muse_audio.c').read_text(), n) for n in ('ptt_cue_at', 'muse_audio_ptt_cue', 'muse_audio_ptt_preview', 'muse_audio_ptt_record_tick'))
        code += r'''
int main(void) {
    const int16_t *samples[]={ptt_outgoing,ptt_incoming,ptt_over};
    const size_t sizes[]={sizeof(ptt_outgoing)/2,sizeof(ptt_incoming)/2,sizeof(ptt_over)/2};
    for(int k=0;k<3;k++) {
        expected=samples[k]; count=reads=writes=ends=0;
        muse_audio_ptt_cue(k,NULL);
        assert(count==sizes[k] && ends==1);
        assert(!reads);
    }
    for(int k=0;k<4;k++) {
        cue_volume=k==0?0:100; speaker_on=k!=1; volume=k==2?0:30; quiet=k==3;
        count=reads=writes=ends=0;
        muse_audio_ptt_cue(MUSE_PTT_RECORD_START,NULL);
        assert(!count && !reads && !writes && !ends);
    }
    cue_volume=100; speaker_on=true; volume=30; quiet=false;
    count=reads=writes=ends=0; expected=ptt_incoming;
    muse_audio_ptt_cue(MUSE_PTT_REPLY_START,still_active);
    assert(writes==2 && count==640 && ends==1 && !reads);
    for (int v=0;v<=100;v+=25) {
        count=reads=writes=ends=0; expected=ptt_outgoing; expected_volume=v;
        muse_audio_ptt_preview(v);
        assert(count==(v ? sizes[0] : 0));
        assert(cue_volume==100 && volume==30); /* preview doesn't change speech or saved cue volume */
    }
    for (int v=0;v<=100;v+=25) {
        cue_volume=v; expected_volume=v; expected=ptt_incoming;
        count=reads=writes=ends=0;
        muse_audio_ptt_cue(MUSE_PTT_REPLY_START,NULL);
        assert(count==(v ? sizes[1] : 0) && volume==30);
    }
    cue_volume=100;
    expected_volume=100;
    count=reads=writes=ends=0;
    size_t cursor=0;
    expected=ptt_outgoing;
    int captured=0;
    while(cursor<sizes[0]) {
        captured++; /* the capture loop admits one microphone chunk before each tick */
        int before=writes;
        muse_audio_ptt_record_tick(&cursor);
        assert(writes==before+1 && !reads);
    }
    assert(count==sizes[0] && captured==writes && ends==1);
    muse_audio_ptt_record_tick(&cursor);
    assert(captured==writes); /* completed cue adds no writes and never consumes mic samples */
    count=reads=writes=ends=0;
    fail=true;
    expected=ptt_outgoing;
    muse_audio_ptt_cue(MUSE_PTT_RECORD_START,NULL);
    assert(writes==1 && ends==1 && !reads);
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            source=Path(tmp)/'cue.c'; binary=Path(tmp)/'cue'
            source.write_text(code)
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror','-I',str(MUSE),str(source),'-o',str(binary)],check=True)
            subprocess.run([str(binary)],check=True)

    def test_ble_cue_epoch_survives_calls_but_not_flush_or_replacement(self):
        source = (MUSE.parent / 'muse_gadget_ble/mg_ble.c').read_text()
        code = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#define MG_PLAY_IDLE 0
static struct { uint32_t stream, flush_seq; int state; } s_play;
static struct { bool held; int call_state; } s_proto;
static uint32_t s_cue_stream, s_cue_flush_seq;
static void mg_lock(void) {}
static void mg_unlock(void) {}
static bool mg_proto_play_held(const void *p) { (void)p; return s_proto.held; }
'''
        code += '\n'.join(_function(source, name) for name in ('playback_cue_current', 'playback_cue_active'))
        code += r'''
int main(void) {
    s_play.stream=s_cue_stream=7; s_play.flush_seq=s_cue_flush_seq=11; s_play.state=1;
    s_proto.call_state=2; /* live BLE call must receive cues too */
    assert(playback_cue_active());
    s_proto.held=true;
    assert(!playback_cue_active() && playback_cue_current()); /* tap pauses; keeps FIFO */
    s_proto.held=false;
    assert(playback_cue_active());
    s_play.flush_seq++; /* flush during cue: same stream ID, still playing */
    assert(!playback_cue_active() && !playback_cue_current());
    s_cue_flush_seq=s_play.flush_seq; /* next reply after decoder/FIFO reset */
    assert(playback_cue_active());
    s_play.stream++;
    assert(!playback_cue_active() && !playback_cue_current());
    s_cue_stream=s_play.stream; s_play.state=MG_PLAY_IDLE;
    assert(!playback_cue_active() && !playback_cue_current());
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            c=Path(tmp)/'epoch.c'; binary=Path(tmp)/'epoch'
            c.write_text(code)
            subprocess.run(['cc','-std=c11','-Wall','-Wextra','-Werror',str(c),'-o',str(binary)],check=True)
            subprocess.run([str(binary)],check=True)
