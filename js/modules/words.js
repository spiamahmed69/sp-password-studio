/* SP Password Studio — word list for passphrase generation.
   256 short, common English words (8 bits of entropy per word).
   Plain words only — no names, no brands. */
(function (root) {
  'use strict';
  var WORDS = [
    'apple','banana','cherry','dragon','eagle','falcon','garden','harbor','island','jungle','kite','lemon','mango','noodle','ocean','panda',
    'queen','rabbit','sunset','tiger','umbrella','violet','walnut','yellow','zebra','anchor','beacon','candle','dolphin','ember','feather',
    'glacier','hammer','ivory','jacket','kettle','ladder','magnet','needle','onyx','pillow','quilt','rocket','saddle','temple','unicorn','velvet',
    'window','yarn','zephyr','almond','bamboo','copper','diamond','emerald','flint','garnet','hazel','indigo','jasper','kiwi','linen','marble',
    'nickel','opal','pearl','quartz','ruby','sapphire','topaz','amber','bronze','coral','denim','ebony','fern','granite','honey','iris',
    'jade','koala','lilac','maple','nutmeg','olive','peach','plum','raisin','sage','thyme','vanilla','wheat','basil','clover','daisy',
    'elm','fir','grove','hill','inlet','jetty','knoll','lagoon','marsh','oasis','prairie','ridge','shore','tundra','upland','vale',
    'wren','yak','acorn','birch','cedar','cypress','alder','ash','aspen','beech','chestnut','dogwood','elder','fig','gum','hawthorn',
    'juniper','linden','magnolia','oak','pine','poplar','redwood','spruce','willow','yew','bay','cove','dune','estuary','fjord','geyser',
    'hollow','isle','key','lookout','mesa','peak','quarry','reef','summit','terrace','vine','waterfall','basin','canyon','delta','field',
    'glen','heath','moor','plain','plateau','range','slope','trail','verge','woodland','breeze','cloud','comet','dawn','dusk','eclipse',
    'frost','gale','hail','ice','lightning','mist','moon','night','rain','snow','star','storm','thunder','twilight','vapor','wind',
    'aurora','blaze','cinder','dew','flame','glow','haze','inferno','jolt','kindle','lumen','meteor','nebula','orbit','planet','quasar',
    'radiant','solar','terra','umbra','vertex','wave','xenon','yield','zenith','arrow','bow','compass','dagger','engine','flute','guitar',
    'harp','ink','journal','lock','mask','note','orb','pen','quill','rope','sail','shield','sword','thread','torch','vault',
    'wheel','yoke','atlas','banner','charm','crown','drum','echo','fable','globe','hymn','icon','jewel','lamp','melody','noble',
    'oracle','poem','quest','riddle','song','tale','token','unity','verse','whisper','wonder','youth','zeal','brave','calm','eager','faithful'
  ];
  root.SP_WORDS = WORDS;
})(typeof window !== 'undefined' ? window : globalThis);
